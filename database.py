import os

from datetime import datetime, timezone

from sqlalchemy import String, Integer, Text, DateTime, select
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

# За замовчуванням використовуємо локальний файл SQLite; для PostgreSQL в .env вказується:
# DATABASE_URL=postgresql+asyncpg://user:password@localhost:5432/logs_db
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite+aiosqlite:///./incidents.db")

engine = create_async_engine(DATABASE_URL, echo=False)
AsyncSessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class IncidentLog(Base):
    __tablename__ = "incident_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    log_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    comp_id: Mapped[str] = mapped_column(String(100), index=True)
    bot_part: Mapped[str] = mapped_column(String(100), index=True)
    severity: Mapped[str] = mapped_column(String(20), index=True)
    raw_log: Mapped[str] = mapped_column(Text)
    root_cause: Mapped[str] = mapped_column(Text)
    recommended_action: Mapped[str] = mapped_column(Text)
    provider_used: Mapped[str] = mapped_column(String(20))
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utc_now)


async def init_db():
    """
    Створює таблиці при старті сервера, якщо їх ще немає
    """
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
