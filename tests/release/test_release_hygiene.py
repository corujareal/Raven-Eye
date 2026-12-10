from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

import pytest

ROOT = Path(__file__).resolve().parents[2]


def git(root, *args):
    subprocess.run(['git', '-C', str(root), '-c', 'user.name=Fixture',
                    '-c', 'user.email=fixture@example.invalid', *args], check=True,
                   capture_output=True)


@pytest.fixture
def checkout(tmp_path):
    root = tmp_path / 'source'
    (root / 'scripts').mkdir(parents=True)
    shutil.copyfile(ROOT / 'scripts/build_release.py', root / 'scripts/build_release.py')
    (root / 'installer').mkdir()
    (root / 'docs').mkdir()
    for name in ['RavenEye.py', 'pyproject.toml', 'installer/install.sh',
                 'installer/uninstall.sh', 'docs/example.md', 'LICENSE', 'NOTICE']:
        (root / name).write_text('committed synthetic source', encoding='utf-8')
    git(root, 'init', '-q')
    git(root, 'add', '.')
    git(root, 'commit', '-qm', 'fixture')
    return root


def run_builder(root, output):
    return subprocess.run([sys.executable, str(root / 'scripts/build_release.py'),
                           '--output', str(output)], capture_output=True)


def test_release_excludes_private_local_files_and_uses_committed_source(checkout, tmp_path):
    root = checkout
    outside = tmp_path / 'outside.txt'
    outside.write_text('synthetic private marker')
    (root / '.env').write_text('synthetic secret')
    (root / 'docs/local-private.txt').write_text('synthetic local marker')
    (root / 'docs/external').symlink_to(outside)
    (root / 'docs/example.md').write_text('dirty synthetic marker')
    (root / 'docs/raveneye.db').write_text('synthetic database')
    (root / 'docs/raven_eye_config.json').write_text('synthetic config')
    (root / 'docs/runtime.pyc').write_text('synthetic cache')
    git(root, 'add', 'docs/raveneye.db', 'docs/raven_eye_config.json', 'docs/runtime.pyc')
    git(root, 'commit', '-qm', 'excluded committed fixture')
    (root / 'reports').mkdir()
    (root / 'reports/report.txt').write_text('synthetic report')
    output = tmp_path / 'candidate.zip'
    assert run_builder(root, output).returncode == 0
    with zipfile.ZipFile(output) as archive:
        names = archive.namelist()
        assert 'RavenEye.py' in names
        assert 'pyproject.toml' in names
        assert 'installer/install.sh' in names
        assert archive.read('LICENSE') == b'committed synthetic source'
        assert archive.read('NOTICE') == b'committed synthetic source'
        assert not any(n.startswith(('.git/', 'reports/', root.name + '/')) for n in names)
        assert not {'.env', 'docs/local-private.txt', 'docs/external'} & set(names)
        assert not any(n.endswith(('.pyc', 'raveneye.db', 'raven_eye_config.json')) for n in names)
        assert archive.read('docs/example.md') == b'committed synthetic source'
    assert output.stat().st_mode & 0o777 == 0o600


def test_committed_link_refused_and_previous_archive_preserved(checkout, tmp_path):
    outside = tmp_path / 'outside.txt'
    outside.write_text('synthetic marker')
    (checkout / 'docs/external').symlink_to(outside)
    git(checkout, 'add', 'docs/external')
    git(checkout, 'commit', '-qm', 'unsafe fixture')
    output = tmp_path / 'candidate.zip'
    output.write_bytes(b'previous archive marker')
    assert run_builder(checkout, output).returncode != 0
    assert output.read_bytes() == b'previous archive marker'
    assert not list(tmp_path.glob('.raveneye-release-*'))


def test_missing_git_checkout_preserves_previous_output(checkout, tmp_path):
    shutil.rmtree(checkout / '.git')
    output = tmp_path / 'candidate.zip'
    output.write_bytes(b'previous archive marker')
    assert run_builder(checkout, output).returncode != 0
    assert output.read_bytes() == b'previous archive marker'


def test_output_symlink_refused(checkout, tmp_path):
    outside = tmp_path / 'outside.txt'
    outside.write_bytes(b'outside marker')
    output = tmp_path / 'candidate.zip'
    output.symlink_to(outside)
    assert run_builder(checkout, output).returncode != 0
    assert output.is_symlink()
    assert outside.read_bytes() == b'outside marker'


def test_archive_validation_failure_preserves_previous_output(checkout, tmp_path):
    (checkout / '.gitattributes').write_text('docs/example.md export-ignore\n')
    git(checkout, 'add', '.gitattributes')
    git(checkout, 'commit', '-qm', 'export attribute fixture')
    output = tmp_path / 'candidate.zip'
    output.write_bytes(b'previous archive marker')
    assert run_builder(checkout, output).returncode != 0
    assert output.read_bytes() == b'previous archive marker'
    assert not list(tmp_path.glob('.raveneye-release-*'))


def test_output_hardlink_refused(checkout, tmp_path):
    import os
    outside = tmp_path / 'outside.txt'
    outside.write_bytes(b'outside marker')
    output = tmp_path / 'candidate.zip'
    os.link(outside, output)
    assert run_builder(checkout, output).returncode != 0
    assert outside.read_bytes() == output.read_bytes() == b'outside marker'


def test_output_inside_source_refused(checkout):
    output = checkout / 'candidate.zip'
    assert run_builder(checkout, output).returncode != 0
    assert not output.exists()


def test_export_substitution_refused_and_previous_archive_preserved(checkout, tmp_path):
    (checkout / '.gitattributes').write_text('docs/example.md export-subst\n')
    (checkout / 'docs/example.md').write_text('synthetic $Format:%H$ marker\n')
    git(checkout, 'add', '.gitattributes', 'docs/example.md')
    git(checkout, 'commit', '-qm', 'export substitution fixture')
    output = tmp_path / 'candidate.zip'
    output.write_bytes(b'previous archive marker')
    assert run_builder(checkout, output).returncode != 0
    assert output.read_bytes() == b'previous archive marker'
    assert not list(tmp_path.glob('.raveneye-release-*'))


@pytest.mark.parametrize('missing', ['LICENSE', 'NOTICE'])
def test_missing_committed_license_files_preserve_previous_archive(checkout, tmp_path, missing):
    git(checkout, 'rm', missing)
    git(checkout, 'commit', '-qm', 'missing license fixture')
    # An uncommitted replacement cannot satisfy the committed-source requirement.
    (checkout / missing).write_text('uncommitted substitute', encoding='utf-8')
    output = tmp_path / 'candidate.zip'
    output.write_bytes(b'previous archive marker')
    assert run_builder(checkout, output).returncode != 0
    assert output.read_bytes() == b'previous archive marker'
    assert not list(tmp_path.glob('.raveneye-release-*'))


def test_default_release_name_matches_v7(checkout, tmp_path):
    result = subprocess.run([sys.executable, str(checkout / 'scripts/build_release.py')],
                            capture_output=True)
    assert result.returncode == 0
    assert (tmp_path / 'RavenEye_v7_0_0_RELEASE.zip').is_file()
    assert not (tmp_path / 'RavenEye_v6_6_6_RELEASE.zip').exists()
