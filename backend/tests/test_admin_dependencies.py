from types import SimpleNamespace

import pytest

from app.core.exceptions import AuthorizationError
from app.db.dependencies import require_admin


@pytest.mark.asyncio
async def test_require_admin_allows_admin_user():
    user = SimpleNamespace(is_admin=True)

    result = await require_admin(user)

    assert result is user


@pytest.mark.asyncio
async def test_require_admin_rejects_non_admin_user():
    user = SimpleNamespace(is_admin=False)

    with pytest.raises(AuthorizationError) as exc_info:
        await require_admin(user)

    assert exc_info.value.status_code == 403
    assert exc_info.value.code == "FORBIDDEN"
    assert (
        exc_info.value.message
        == "Administrator privileges are required for this action."
    )