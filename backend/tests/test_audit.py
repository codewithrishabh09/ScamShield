from uuid import uuid4

import pytest

from app.services.audit import create_audit_log


@pytest.mark.asyncio
async def test_create_audit_log(db_session):
    audit_log = await create_audit_log(
        db_session,
        user_id=None,
        action="test.action",
        resource_type="test",
        resource_id=uuid4(),
        ip_address="127.0.0.1",
        user_agent="pytest",
        metadata={
            "test": True,
        },
    )

    assert audit_log.user_id is None
    assert audit_log.action == "test.action"
    assert audit_log.resource_type == "test"
    assert audit_log.ip_address == "127.0.0.1"
    assert audit_log.user_agent == "pytest"
    assert audit_log.extra_metadata["test"] is True
