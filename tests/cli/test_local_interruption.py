from pathlib import Path
import select
import signal
import subprocess
import sys

import pytest

from raveneye_pkg import state
from raveneye_pkg.constants import CONFIG_FILE

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX terminal signals")
def test_interrupting_log_watch_does_not_rewrite_configuration(tmp_path):
    config = tmp_path / CONFIG_FILE
    original = b'{"language":"es"}\n'
    config.write_bytes(original)
    log = tmp_path / "local.log"
    log.write_text("ready\n")
    process = subprocess.Popen(
        [sys.executable, "-u", str(ROOT / "RavenEye.py"), "logs", "--watch", str(log)],
        cwd=tmp_path, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        assert select.select([process.stdout], [], [], 12)[0]
        assert "ready" in process.stdout.readline()
        process.send_signal(signal.SIGINT)
        out, err = process.communicate(timeout=8)
        assert process.returncode == 0 and "Traceback" not in err
        assert config.read_bytes() == original
        assert "detenido" in out
        assert set(tmp_path.iterdir()) == {config, log}
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


def test_early_interrupt_never_writes_empty_settings(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "config", {})
    path = Path(CONFIG_FILE)
    path.write_text('{"language":"ru"}')
    with pytest.raises(SystemExit):
        state.signal_handler(signal.SIGINT, None)
    assert path.read_text() == '{"language":"ru"}'


@pytest.mark.parametrize("lang,word", [
    ("en", "Missing"), ("es", "Faltan"), ("pt", "Faltam"), ("ru", "Отсутствуют")
])
def test_local_runtime_error_keeps_dependency_gate(monkeypatch, capsys, lang, word):
    from raveneye_pkg import doctor
    monkeypatch.setattr(state, "config", {"language": lang})
    monkeypatch.setattr(doctor, "_available", lambda name: False)
    with pytest.raises(SystemExit) as caught:
        state.check_dependencies()
    message = capsys.readouterr().out
    assert caught.value.code == 1
    assert word in message and "raven doctor" in message
    assert "sudo" not in message


def test_log_reader_restores_previous_interrupt_handler(monkeypatch):
    from raveneye.cli import log_viewer

    previous = signal.getsignal(signal.SIGINT)

    async def failing_watch(*_args, **_kwargs):
        raise OSError("aborted")

    monkeypatch.setattr(log_viewer, "watch", failing_watch)
    with pytest.raises(OSError):
        log_viewer.run_watch("test.log")
    assert signal.getsignal(signal.SIGINT) is previous
