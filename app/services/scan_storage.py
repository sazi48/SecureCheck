
from sqlalchemy.orm import Session

from app.models.scan_history import ScanHistory


def save_scan(
    db: Session,
    domain: str,
    result: dict,
    user_id: int,
) -> ScanHistory:
    scan = ScanHistory(
        user_id=user_id,
        domain=domain,
        result=result,
    )

    db.add(scan)
    db.commit()
    db.refresh(scan)

    return scan
