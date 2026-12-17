"""Exercise the installed wheel outside the checkout, with a disposable profile."""
import csv
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import tempfile

from click.testing import CliRunner

from raveneye.cli.main import main
from raveneye_pkg import i18n, local_settings, reports, state
from raveneye_pkg.constants import CONFIG_FILE


LANGUAGES = {
    "en": ("I see you", "Executive summary", "FINAL REPORT"),
    "pt": ("Eu vejo você", "Resumo executivo", "RELATÓRIO FINAL"),
    "es": ("Te veo", "Resumen ejecutivo", "INFORME FINAL"),
    "ru": ("Я тебя вижу", "Сводка", "ИТОГОВЫЙ ОТЧЁТ"),
}


def verify_reports():
    assert local_settings.installed(), "Run against the installed package, outside the source tree"
    settings = local_settings.settings_path()
    assert settings == Path(os.environ["XDG_CONFIG_HOME"]) / "raveneye" / CONFIG_FILE
    Path(CONFIG_FILE).write_text('{"language":"ru"}', encoding="utf-8")
    assert i18n.saved_language() == "en"
    settings.parent.mkdir(parents=True, mode=0o700)
    source = Path("profile.json")
    source.write_text(json.dumps({
        "target": {"domain": "Проверка.test"},
        "timestamp": "2026-01-02",
        "crawler": {"list": [{"url": "https://example.test/?token=PRIVATE_VALUE",
                              "title": "Пример, CSV"}]},
        "api_key": "PRIVATE_VALUE",
        "cookie": "PRIVATE_VALUE",
    }), encoding="utf-8")
    runner = CliRunner()
    for number, (code, (slogan, heading, title)) in enumerate(LANGUAGES.items(), 1):
        previous = "es" if code == "en" else "en"
        saved = json.dumps({"language": previous})
        settings.write_text(saved, encoding="utf-8")
        state.config = {}
        version = runner.invoke(main, ["version"])
        assert version.exit_code == 0 and LANGUAGES[previous][0] in version.output
        assert i18n.choose_language(state.config, lambda _: str(number), lambda _: None)
        version = runner.invoke(main, ["version"])
        assert version.exit_code == 0 and slogan in version.output
        for fmt in ("txt", "json", "html", "markdown", "csv", "pdf"):
            name = code + "-output"
            out = reports.convert_report(source, name, fmt)
            assert out.stat().st_mode & 0o077 == 0
            data = out.read_bytes()
            assert data
            if fmt == "pdf":
                text = subprocess.check_output(
                    ["pdftotext", "-layout", str(out), "-"], encoding="utf-8", timeout=30
                )
                assert "■" not in text and "\ufffd" not in text
            else:
                text = data.decode("utf-8-sig")
            if fmt == "txt":
                assert title in text
            elif fmt == "json":
                assert json.loads(text)["meta"]["target"]["domain"] == "Проверка.test"
            elif fmt == "csv":
                rows = list(csv.reader(StringIO(text)))
                assert len(rows) == 2 and rows[1][2] == "Пример, CSV"
            else:
                assert heading in text and "Проверка.test" in text, (code, fmt)
            assert "PRIVATE_VALUE" not in text, (code, fmt)
            try:
                reports.convert_report(source, name, fmt)
            except FileExistsError:
                pass
            else:
                raise AssertionError(f"Existing {fmt} report was replaced")
            assert data == out.read_bytes()
        assert settings.read_text(encoding="utf-8") == saved
        print(f"{code} passed all six formats and retained the saved language")


if __name__ == "__main__":
    from contextlib import chdir
    from unittest.mock import patch

    with tempfile.TemporaryDirectory() as root:
        profile = Path(root).resolve()
        with chdir(profile), patch.dict(os.environ, {
            "HOME": str(profile),
            "XDG_DATA_HOME": str(profile / "data"),
            "XDG_CONFIG_HOME": str(profile / "config"),
            "XDG_STATE_HOME": str(profile / "state"),
            "RAVENEYE_PORTABLE": "0",
        }):
            verify_reports()
