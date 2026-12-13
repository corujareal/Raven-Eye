from raveneye.network.scope_guard import ScopeGuard
from raveneye.crawler.filters import Scope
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
