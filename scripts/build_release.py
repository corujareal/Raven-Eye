#!/usr/bin/env python3
"""Build a private source ZIP from committed Git objects, not local files."""
import argparse
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
ROOT_FILES = {'.env.example', '.gitignore', '.gitleaksignore', 'CHANGELOG.md',
              'MIGRATION.md', 'README.md', 'RavenEye.py', 'SECURITY.md',
              'pyproject.toml', 'LICENSE', 'COPYING', 'NOTICE'}
SOURCE_DIRS = {'.github', 'assets', 'benchmarks', 'deploy', 'docs', 'examples',
               'installer', 'native', 'raveneye', 'raveneye_pkg', 'scripts', 'tests'}
EXCLUDED_NAMES = {'.git', '__pycache__', '.pytest_cache', '.mypy_cache',
                  '.ruff_cache', '.venv', 'venv'}
EXCLUDED_FILES = {'raveneye.db', '.coverage', '.env', 'raven_eye_config.json',
                  'raveneye.log', 'raveneye_audit_log.txt'}
RUNTIME_DIRS = {'reports', 'data', 'me'}


def included(path):
    p = PurePosixPath(path)
    if any(part in EXCLUDED_NAMES or part in EXCLUDED_FILES for part in p.parts):
        return False
    if p.suffix.lower() in {'.pyc', '.pyo'}:
        return False
    if len(p.parts) == 1:
        return path in ROOT_FILES
    if p.parts[0] not in SOURCE_DIRS:
        return False
    if p.parts[0] == 'installer' and p.parts[1] in RUNTIME_DIRS:
        return False
    return p.parts[:2] != ('native', 'target')


def git(*args, **kwargs):
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env['GIT_LITERAL_PATHSPECS'] = '1'
    return subprocess.run(['git', '-C', str(ROOT), *args], env=env,
                          check=True, stderr=subprocess.PIPE, **kwargs)


def source_inventory():
    top = Path(os.fsdecode(git('rev-parse', '--show-toplevel', stdout=subprocess.PIPE).stdout).rstrip('\n'))
    if top.resolve() != ROOT:
        raise ValueError('Run from a dedicated Git source checkout')
    revision = git('rev-parse', '--verify', 'HEAD^{commit}', stdout=subprocess.PIPE).stdout.decode('ascii').strip()
    entries = git('ls-tree', '-r', '-z', '--full-tree', revision, stdout=subprocess.PIPE).stdout
    files = []
    for entry in entries.split(b'\0'):
        if not entry:
            continue
        meta, raw_path = entry.split(b'\t', 1)
        path = raw_path.decode('utf-8')
        p = PurePosixPath(path)
        if p.is_absolute() or '..' in p.parts or '\\' in path or any(ord(c) < 32 or ord(c) == 127 for c in path):
            raise ValueError('Unsafe committed source path')
        if not included(path):
            continue
        mode, kind, _ = meta.split()
        if kind != b'blob' or mode not in {b'100644', b'100755'}:
            raise ValueError('Selected source contains a link or unsupported Git entry')
        files.append(path)
    if not {'RavenEye.py', 'pyproject.toml', 'installer/install.sh', 'installer/uninstall.sh', 'LICENSE', 'NOTICE'} <= set(files):
        raise ValueError('Incomplete committed source inventory')
    return revision, sorted(files)


def validate_destination(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError('Output must be an ordinary, singly linked file')
    if hasattr(os, 'getuid') and info.st_uid != os.getuid():
        raise ValueError('Output must belong to the current user')


def build(output):
    output = output.expanduser()
    output = output.parent.resolve(strict=True) / output.name
    if output == ROOT or ROOT in output.parents or output.suffix.lower() != '.zip':
        raise ValueError('Output must be a ZIP outside the source checkout')
    validate_destination(output)
    revision, files = source_inventory()
    fd, temporary = tempfile.mkstemp(prefix='.raveneye-release-', suffix='.zip', dir=output.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            git('archive', '--format=zip', revision, '--', *files, stdout=stream)
            stream.flush()
            os.fsync(stream.fileno())
        with zipfile.ZipFile(temporary) as archive:
            allowed_dirs = {str(parent) + '/' for name in files for parent in PurePosixPath(name).parents if str(parent) != '.'}
            entries = archive.infolist()
            names = [entry.filename for entry in entries if not entry.is_dir()]
            if sorted(names) != files or len({entry.filename for entry in entries}) != len(entries):
                raise ValueError('Archive differs from committed inventory')
            for entry in entries:
                mode = entry.external_attr >> 16
                if entry.is_dir():
                    if entry.filename not in allowed_dirs or not (stat.S_ISDIR(mode) or (entry.create_system == 0 and mode == 0)):
                        raise ValueError('Unexpected archive directory')
                elif not (stat.S_ISREG(mode) or (entry.create_system == 0 and mode == 0)):
                    raise ValueError('Non-regular archive entry')
            if archive.testzip() is not None:
                raise ValueError('Archive integrity check failed')
            # Git export attributes can transform otherwise valid archive members.
            # Compare with committed blobs before replacing any existing ZIP.
            for name in files:
                committed = git('cat-file', 'blob', revision + ':' + name,
                                stdout=subprocess.PIPE).stdout
                if archive.read(name) != committed:
                    raise ValueError('Archive content differs from committed source')
        validate_destination(output)
        os.replace(temporary, output)
    finally:
        Path(temporary).unlink(missing_ok=True)
    return output


def main():
    parser = argparse.ArgumentParser(description='Build a clean ZIP from committed RavenEye source (Git checkout required).')
    parser.add_argument('name', nargs='?', default='RavenEye_v7_0_0_RELEASE')
    parser.add_argument('--output', '-o', help='ZIP output path outside the checkout')
    args = parser.parse_args()
    if not args.output and (Path(args.name).name != args.name or args.name in {'.', '..'} or '\\' in args.name):
        parser.error('name must be a filename, not a path')
    output = Path(args.output) if args.output else ROOT.parent / (args.name + '.zip')
    try:
        print(build(output))
    except (OSError, ValueError, subprocess.CalledProcessError, zipfile.BadZipFile):
        parser.exit(1, 'Release build failed; previous output has not been replaced. Check checkout, inventory and destination.\n')


if __name__ == '__main__':
    main()
