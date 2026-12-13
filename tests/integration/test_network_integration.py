import pytest
from raveneye.core.logger import redact
from raveneye.network.session import AsyncSession

@pytest.mark.asyncio
async def test_async_session_is_lazy_and_closes_cleanly():
    session = AsyncSession(user_agent='RavenEye/6.6.6', timeout=5, requests_per_second=100)
    assert session.session is None
    async with session as entered:
        assert entered.session is not None
        assert not entered.session.closed
    assert entered.session.closed

@pytest.mark.asyncio
async def test_secret_redaction_is_stable():
    assert redact('Authorization: Bearer supersecret') == 'Authorization=<redacted>'
    assert redact('token=abcdef') == 'token=<redacted>'
