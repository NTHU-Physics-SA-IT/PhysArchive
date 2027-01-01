from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core import drain
from app.core.config import settings

engine = create_async_engine(
    f"postgresql+asyncpg://{settings.DB_USER}:{settings.DB_PASSWORD}@"
    f"{settings.DB_HOST}:{settings.DB_PORT}/{settings.DB_NAME}",
    echo=False,
    future=True
)

AsyncSessionLocal = sessionmaker(
    bind=engine, class_=AsyncSession, expire_on_commit=False
)


def observe_transactions(factory):
    # Scope listeners to this factory. No global event hooks or SQL probes.
    class ObservedSession(Session):
        pass

    event.listen(ObservedSession, "after_transaction_create", drain.transaction_started)
    event.listen(ObservedSession, "after_transaction_end", drain.transaction_ended)
    factory.configure(sync_session_class=ObservedSession)


if settings.DRAIN_TELEMETRY_ENABLED:
    observe_transactions(AsyncSessionLocal)


async def get_session() -> AsyncSession:
    async with AsyncSessionLocal() as session:
        try:
            yield session
        finally:
            await session.close()
