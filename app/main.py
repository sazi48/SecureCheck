from fastapi import FastAPI
from app.api.scan import router as scan_router

app = FastAPI()

@app.get("/")
def read_root():
    return {"message:" "SecureCheck is running!"}

app.include_router(scan_router)