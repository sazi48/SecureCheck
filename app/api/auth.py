from typing import Annotated
import os
from fastapi import Response

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt.exceptions import InvalidTokenError
from pydantic import BaseModel, ConfigDict, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from app.database import SessionLocal
from app.limiter import limiter
from app.models.consent import ConsentRecord
from app.models.user import User
from sqlalchemy.exc import IntegrityError

CONSENT_POLICY_VERSION = "2026-10-12-v1"
router = APIRouter(prefix="/api/auth", tags=["Authentication"])

bearer_scheme = HTTPBearer(auto_error=False)
COOKIE = "__Host-securecheck" if os.getenv("SC_ORIGIN") else "securecheck_dev"


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


DatabaseSession = Annotated[Session, Depends(get_db)]


def get_current_user(
    request: Request,
    credentials: Annotated[
        HTTPAuthorizationCredentials | None,
        Depends(bearer_scheme),
    ],
    db: DatabaseSession,
) -> User:
    token = credentials.credentials if credentials else request.cookies.get(COOKIE)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = decode_access_token(token)
        subject = payload.get("sub")

        if not isinstance(subject, str) or not subject.isascii() or not subject.isdigit():
            raise InvalidTokenError("Invalid subject")

        if len(subject) > 10 or int(subject) > 2147483647:
            raise InvalidTokenError("Invalid subject")
        user_id = int(subject)

    except InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = db.get(User, user_id)

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return user


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    consent: bool
    consent_version: str = Field(min_length=1, max_length=50)



class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: EmailStr


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserResponse


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
@limiter.limit("3/minute")
def register(
    request: Request,
    data: RegisterRequest,
    db: DatabaseSession,
):
    # 1. Проверяем согласие на обработку персональных данных.
    if not data.consent:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Consent to personal data processing is required",
        )

    # 2. Проверяем версию политики.
    if data.consent_version != CONSENT_POLICY_VERSION:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported consent policy version",
        )

    # 3. Нормализуем email.
    email = str(data.email).strip().lower()

    # 4. Проверяем, не зарегистрирован ли такой пользователь.
    existing_user = db.scalar(
        select(User).where(User.email == email)
    )

    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists",
        )

    # 5. Создаём пользователя.
    user = User(
        email=email,
        password_hash=hash_password(data.password),
    )

    try:
        db.add(user)

        # Сохраняем пользователя внутри транзакции,
        # чтобы получить его ID, не завершая транзакцию.
        db.flush()

        # 6. Создаём запись о согласии.
        consent_record = ConsentRecord(
            user_id=user.id,
            consent_type="personal_data_processing",
            policy_version=CONSENT_POLICY_VERSION,
        )

        db.add(consent_record)

        # 7. Сохраняем пользователя и согласие вместе.
        db.commit()
        db.refresh(user)

    except IntegrityError as exc:
        db.rollback()
        if db.scalar(select(User.id).where(User.email == email)) is not None:
            raise HTTPException(409, "An account with this email already exists") from exc
        raise
    except Exception:
        db.rollback()
        raise

    return user


@router.post("/login", response_model=TokenResponse)
@limiter.limit("5/minute")
def login(
    request: Request,
    data: LoginRequest,
    db: DatabaseSession,
):
    return authenticate(data, db)


def authenticate(data: LoginRequest, db: DatabaseSession):
    email = str(data.email).strip().lower()

    user = db.scalar(
        select(User).where(User.email == email)
    )

    if user is None or not verify_password(
        data.password, user.password_hash
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = create_access_token(str(user.id))

    return {
        "access_token": token,
        "token_type": "bearer",
        "user": user,
    }

@router.get("/me", response_model=UserResponse)
def get_me(current_user: Annotated[User, Depends(get_current_user)]):
    return current_user


@router.post("/session", response_model=UserResponse)
@limiter.limit("5/minute")
def browser_login(request: Request, response: Response, data: LoginRequest, db: DatabaseSession):
    session = authenticate(data, db)
    response.set_cookie(COOKIE, session["access_token"], max_age=1800, httponly=True,
                        secure=bool(os.getenv("SC_ORIGIN")), samesite="strict", path="/")
    return session["user"]


@router.get("/session")
def session_status(request: Request, db: DatabaseSession):
    if not request.cookies.get(COOKIE):
        return {"authenticated": False}
    try:
        get_current_user(request, None, db)
    except HTTPException as error:
        if error.status_code != 401:
            raise
        return {"authenticated": False}
    return {"authenticated": True}


@router.post("/logout")
def logout(response: Response):
    response.delete_cookie(COOKIE, secure=bool(os.getenv("SC_ORIGIN")), httponly=True,
                           samesite="strict", path="/")
    return {"ok": True}
