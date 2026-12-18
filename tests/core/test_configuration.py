from pathlib import Path
import subprocess
import sys
import tomllib

from raveneye.core.config import RavenConfig, load_config
from raveneye.crawler.filters import Scope


def test_version():
    project = Path(__file__).resolve().parents[2] / "pyproject.toml"
    version = tomllib.loads(project.read_text(encoding="utf-8"))["tool"]["poetry"]["version"]
    assert RavenConfig().version == load_config().version == version


def test_version_follows_package_on_upgrade(tmp_path):
    # A future package version must override stale settings without rewriting them.
    config = tmp_path / "previous.json"
    original = '{"version":"6.6.5"}'
    config.write_text(original)
    code = """
import raveneye
raveneye.__version__ = "7.0.0"
from raveneye.core.config import RavenConfig, load_config
import sys
print(RavenConfig().version, load_config(sys.argv[1]).version)
"""
    result = subprocess.run([sys.executable, "-c", code, str(config)],
                            cwd=Path(__file__).resolve().parents[2],
                            capture_output=True, text=True, timeout=15, check=True)
    assert result.stdout.strip() == "7.0.0 7.0.0"
    assert config.read_text() == original


def test_crawler_per_host_rate_limit_is_configurable():
    config = RavenConfig(per_host_requests_per_second=2.5)
    assert config.per_host_requests_per_second == 2.5
def test_scope():
    s=Scope(domains=['example.com'],exclude=['/logout'])
    assert s.allows('https://example.com/a')
    assert not s.allows('https://evil.com/a')
    assert not s.allows('https://example.com/logout')
