from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_release_builder_excludes_runtime_artifacts():
    builder = (ROOT / "scripts" / "build_release.py").read_text(encoding="utf-8")
    assert "raveneye.db" in builder
    assert ".pytest_cache" in builder
    assert "__pycache__" in builder
    assert ".pyc" in builder
    assert "raven_eye_config.json" in builder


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
