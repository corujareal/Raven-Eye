from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_default_archive_name_uses_package_version_and_preserves_previous_release(tmp_path):
    import shutil
    import subprocess
    import sys
    import zipfile

    source = tmp_path / "project"
    builder = source / "scripts" / "build_release.py"
    builder.parent.mkdir(parents=True)
    shutil.copyfile(ROOT / "scripts" / builder.name, builder)
    (source / "RavenEye.py").write_text('raise RuntimeError("never execute during packaging")')
    project = source / "pyproject.toml"
    command = [sys.executable, "-IS", str(builder)]
    previous = tmp_path / "RavenEye_v6_6_6_RELEASE.zip"
    previous.write_bytes(b"previous")
    for version in ("7.0.0", "7.0.1"):
        project.write_text(f'[tool.poetry]\nversion = "{version}"\n')
        result = subprocess.run(command, check=True, text=True, capture_output=True, timeout=15)
        target = tmp_path / f"RavenEye_v{version.replace('.', '_')}_RELEASE.zip"
        assert Path(result.stdout.strip()) == target
        with zipfile.ZipFile(target) as archive:
            assert archive.read("pyproject.toml") == project.read_bytes()
        assert target.stat().st_mode & 0o777 == 0o600
        assert subprocess.run(command, capture_output=True, timeout=15).returncode != 0
        assert previous.read_bytes() == b"previous"


def test_invalid_release_metadata_cannot_supply_a_default_filename(tmp_path):
    import shutil
    import subprocess
    import sys

    source = tmp_path / "project"
    builder = source / "scripts" / "build_release.py"
    builder.parent.mkdir(parents=True)
    shutil.copyfile(ROOT / "scripts" / builder.name, builder)
    (source / "RavenEye.py").touch()
    for data in ('version = "../PRIVATE"', 'version = 7', 'version = "PRIVATE"', 'bad TOML'):
        (source / "pyproject.toml").write_text("[tool.poetry]\n" + data)
        result = subprocess.run([sys.executable, "-IS", str(builder)], text=True,
                                capture_output=True, timeout=15)
        assert result.returncode == 2
        assert "PRIVATE" not in result.stderr and "Traceback" not in result.stderr
        assert not list(tmp_path.glob("*.zip"))


def test_release_builder_excludes_runtime_artifacts():
    builder = (ROOT / "scripts" / "build_release.py").read_text(encoding="utf-8")
    assert "raveneye.db" in builder
    assert ".pytest_cache" in builder
    assert "__pycache__" in builder
    assert ".pyc" in builder
    assert "raven_eye_config.json" in builder


def test_python_packages_select_only_source_modules(tmp_path):
    """Use the declared include patterns with a local, untracked data tree."""
    import tomllib

    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["poetry"]
    packages = ("raveneye", "raveneye_pkg")
    modules = {file.relative_to(ROOT) for package in packages for file in (ROOT / package).rglob("*.py")}
    assert Path("raveneye/reports/pdf.py") in modules and Path("raveneye_pkg/doctor.py") in modules
    for path in modules | {Path("raveneye/.env"), Path("raveneye_pkg/raven_eye_config.json"),
                           Path("raveneye/data/local.db-wal"), Path("raveneye/core/trace.log"),
                           Path("raveneye/reports/.raveneye-export-sample/copy.pdf")}:
        file = tmp_path / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.touch()

    selected = set()
    for package in project["packages"]:
        for path in tmp_path.glob(package["include"]):
            files = path.rglob("*") if path.is_dir() else [path]
            selected.update(file.relative_to(tmp_path) for file in files if file.is_file())
    assert selected == modules


def test_packaging_omits_personal_data_and_preserves_existing_artifacts(tmp_path):
    import shutil
    import subprocess
    import sys
    import zipfile

    project = tmp_path / "source"
    scripts = project / "scripts"
    scripts.mkdir(parents=True)
    builder = scripts / "build_release.py"
    shutil.copyfile(ROOT / "scripts" / builder.name, builder)
    private = ["output/log.jsonl", ".raveneye_trash/file", "raveneye.db-wal",
               ".env.local", "app.log.1", "data/settings.db", "reports/a.pdf",
               ".raveneye-files.json", "_vendor/example.py", ".git/config",
               "events.jsonl", "events.jsonl.1", "session/records.jsonl.gz",
               "raven_eye_config.json.bak", "raveneye_audit_log.txt.1",
               "raven_eye_config.json~", ".env~", "personal.sqlite3.bak",
               "activity.LoG", "logs/trace.JSONL.1", "profile.Db", "profile.Db-wal",
               "session.sQLite-shm", "session.SQLite3-journal", "storage.db~", "state.jsonl~",
               ".ENV.local", "Reports/private.txt", "Data/notes.txt", "RAVEN_EYE_CONFIG.JSON.bak"]
    for name in private:
        path = project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("private")
    (project / "alias.txt").symlink_to(project / ".env.local")
    (project / "RavenEye.py").write_text("# fixture")
    (project / ".env.example").write_text("PUBLIC=")
    public = {"raveneye/reports/pdf.py", "raveneye_pkg/doctor.py"}
    for name in public:
        path = project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("# public module")
    prior = tmp_path / ".preview_build"
    prior.mkdir()
    (prior / "keep").write_text("work in progress")
    target = tmp_path / "release.zip"
    cmd = [sys.executable, str(builder), "preview", "--output", str(target)]
    subprocess.run(cmd, check=True)
    with zipfile.ZipFile(target) as archive:
        assert set(archive.namelist()) == public | {"RavenEye.py", "scripts/build_release.py", ".env.example"}
    target.write_bytes(b"previous")
    assert subprocess.run(cmd, capture_output=True).returncode != 0
    assert target.read_bytes() == b"previous"
    assert (prior / "keep").read_text() == "work in progress"
