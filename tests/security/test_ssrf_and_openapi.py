import pytest
from raveneye.network.ssrf_guard import validate_url, SSRFBlocked
def test_ssrf_rejects_literal_private_ip():
    with pytest.raises(SSRFBlocked):
        validate_url('http://127.0.0.1/')


def test_ssrf_rejects_private_dns_resolution(monkeypatch):
    def fake_getaddrinfo(*args, **kwargs):
        return [(2,1,6,'',('10.0.0.5',80))]
    monkeypatch.setattr('socket.getaddrinfo', fake_getaddrinfo)
    with pytest.raises(SSRFBlocked):
        validate_url('https://example.invalid/')
