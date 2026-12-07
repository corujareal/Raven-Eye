import random

from raveneye.network.scope_guard import ScopeGuard
from raveneye.crawler.filters import Scope
from raveneye.scanner.passive_checks import scan_headers


def test_scope_guard_blocks_excluded_paths_and_suffix_collisions():
    guard = ScopeGuard(domains={'example.com', '*.example.com'}, excludes=('/private*',))
    import pytest
    with pytest.raises(ValueError):
        guard.check('https://example.com/private/admin')
    with pytest.raises(ValueError):
        # suffix collision must never become in-scope
        guard.check('https://evil-example.com/')
    assert guard.check('https://api.example.com/public')


def test_path_scope_matches_exact_prefix_and_segment_descendants_only():
    scope = Scope(domains={"example.com"}, paths=["/api"])
    guard = ScopeGuard(domains={"example.com"}, paths=("/api",))

    for path in ("/api", "/api/", "/api/v1/items"):
        url = f"https://example.com{path}"
        assert scope.allows(url)
        assert guard.check(url) == url

    for path in ("/apiary", "/api-v2", "/apix/child"):
        url = f"https://example.com{path}"
        assert not scope.allows(url)
        import pytest
        with pytest.raises(ValueError, match="caminho"):
            guard.check(url)


def test_scanner_headers_survive_malformed_fuzz_inputs():
    rnd = random.Random(45001)
    alphabet = "abcXYZ0123;:'\"/\\<>[]{}()_-?=&% "
    for _ in range(500):
        headers = {
            'Content-Type': rnd.choice(['text/html', 'application/json', '', 'text/plain']),
            'Server': ''.join(rnd.choice(alphabet) for _ in range(rnd.randrange(0, 40))),
            'Set-Cookie': ''.join(rnd.choice(alphabet) for _ in range(rnd.randrange(0, 80))),
        }
        body = ''.join(rnd.choice(alphabet) for _ in range(rnd.randrange(0, 500)))
        findings = scan_headers(rnd.choice(['http://example.com/', 'https://example.com/']), headers, body)
        assert isinstance(findings, list)
