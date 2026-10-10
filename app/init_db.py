from app.database import engine
from app.models.scan_history import Base

def init_db() -> None:
    Base.metadata.create_all(bind=engine)
    print("Таблицы базы данных проверены и созданы при необходимости.")

if __name__ == "__main__":
    init_db()
    engine.dispose()