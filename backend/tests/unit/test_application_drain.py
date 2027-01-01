"""Integration with the guarded isolated database and real application helpers."""

import asyncio
from unittest.mock import Mock
from uuid import uuid4

import pytest
from sqlalchemy import func, literal, select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.api.services import archives
from app.core import drain
from app.db.session import observe_transactions
from app.models.models import ArchiveSubmission, ArchiveType


@pytest.fixture
def observer(monkeypatch):
    worker = drain.Observer("web")
    monkeypatch.setattr(drain, "_current", worker)
    return worker


@pytest.fixture
def observed_factory(session_maker):
    factory = async_sessionmaker(session_maker.kw["bind"], expire_on_commit=False)
    observe_transactions(factory)
    return factory


@pytest.mark.asyncio
async def test_orm_outer_transaction_ends_on_commit_rollback_or_close(
    observer, session_maker, observed_factory
):
    async with observed_factory() as session:
        assert await session.scalar(select(literal(1))) == 1
        async with session.begin_nested():
            assert await session.scalar(select(literal(2))) == 2
            assert observer.active["transaction"] == 1
        assert observer.active["transaction"] == 1
        await session.commit()
        assert observer.active["transaction"] == 0
        assert await session.scalar(select(literal(3))) == 3
        assert observer.active["transaction"] == 1
        await session.rollback()
        assert observer.active["transaction"] == 0
        assert await session.scalar(select(literal(4))) == 4
        assert observer.active["transaction"] == 1
    assert observer.active["transaction"] == 0
    assert observer.started["transaction"] == 3
    async with session_maker() as other, other.begin():
        assert await other.scalar(select(literal(5))) == 5
        assert observer.active["transaction"] == 0
    assert observer.started["transaction"] == 3
    assert not observer.invalid


@pytest.mark.asyncio
async def test_cancelled_transaction_leaves_other_session_counted(
    observer, observed_factory
):
    connected = asyncio.get_running_loop().create_future()

    async def hold_transaction():
        async with observed_factory() as session, session.begin():
            connected.set_result(await session.scalar(select(func.pg_backend_pid())))
            await asyncio.Event().wait()

    async with asyncio.timeout(10), observed_factory() as survivor:
        pid = await survivor.scalar(select(func.pg_backend_pid()))
        async with asyncio.TaskGroup() as group:
            task = group.create_task(hold_transaction())
            assert await connected != pid
            assert observer.active["transaction"] == 2
            task.cancel()
        assert task.cancelled()
        assert observer.active["transaction"] == 1
        assert await survivor.scalar(select(func.pg_backend_pid())) == pid
        await survivor.commit()
    assert observer.active["transaction"] == 0
    assert observer.started["transaction"] == 2
    assert not observer.invalid


@pytest.mark.asyncio
async def test_retained_compensation_releases_count_without_storage_access(
    observer, monkeypatch, make_user, session_maker, observed_factory
):
    user = await make_user()
    key = f"archive-submissions/drain-{uuid4().hex}.pdf"
    submission = ArchiveSubmission(
        subject="Physics",
        category="physics",
        name="Drain test",
        academic_year=113,
        archive_type=ArchiveType.FINAL,
        professor="Test",
        object_name=key,
        requester_id=user.id,
    )
    async with session_maker.begin() as session:
        session.add(submission)

    # Compensation also retains on database errors. Record a successful fresh
    # query, then assert outside the helper's broad exception handler.
    count_references = archives._committed_upload_reference_count
    observations = []

    async def referenced(object_name):
        count = await count_references(object_name)
        observations.append((object_name, count, observer.active["compensation"]))
        return count

    storage = Mock(spec_set=["remove_object"])
    try:
        monkeypatch.setattr(archives.db_session, "AsyncSessionLocal", observed_factory)
        monkeypatch.setattr(archives, "_committed_upload_reference_count", referenced)
        await archives._compensate_failed_upload(key, storage)
    finally:
        async with session_maker.begin() as session:
            await session.delete(submission)

    assert observations == [(key, 1, 1)]
    storage.remove_object.assert_not_called()
    assert observer.active["transaction"] == 0
    assert observer.started["transaction"] == 1
    assert observer.active["compensation"] == 0
    assert observer.started["compensation"] == 1
    assert observer.started["storage"] == 0
    assert not observer.invalid
