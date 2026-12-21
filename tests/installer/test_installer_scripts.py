from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib
import pytest


ROOT = Path(__file__).resolve().parents[2]
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["poetry"]["version"]


def _env(tmp_path: Path) -> dict[str, str]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    fake_bin = tmp_path / "fake-bin"
    fake_bin.mkdir()
    sudo_log = tmp_path / "sudo.log"
    sudo = fake_bin / "sudo"
    sudo.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$*" >> "$SUDO_LOG"\nexec "$@"\n',
        encoding="utf-8",
    )
    sudo.chmod(0o755)
    tools_bin = tmp_path / "system-tools"
    tools_bin.mkdir()
    for tool in (
        "sh", "env", "dirname", "sed", "head", "uname", "id", "tar",
        "mktemp", "find", "mkdir", "rm", "rmdir", "cp", "mv", "grep",
        "chmod", "cat",
    ):
        executable = shutil.which(tool)
        if executable:
            (tools_bin / tool).symlink_to(executable)
    fake_python = tmp_path / "fake-python"
    fake_python.write_text(
        '#!/bin/sh\n'
        'if [ "${1:-}" = "-m" ] && [ "${2:-}" = "pip" ]; then printf "%s\\n" "$*" >> "$PYTHON_LOG"; requirement_file=0; for argument in "$@"; do if [ "$requirement_file" = 1 ]; then cat "$argument" >> "$PIP_REQUIREMENTS_LOG"; requirement_file=0; elif [ "$argument" = "-r" ]; then requirement_file=1; fi; done; exit 0; fi\n'
        'if [ "${1:-}" = "-m" ] && [ "${2:-}" = "playwright" ]; then printf "%s\\n" "$*" >> "$PYTHON_LOG"; exit 0; fi\n'
        'if [ "${1:-}" = "-c" ]; then case "${2:-}" in *"chromium_runtime_smoke"*) if [ "${FAIL_BROWSER_SMOKE:-0}" = "1" ]; then exit 47; fi ;; esac; printf "%s\\n" "$*" >> "$PYTHON_LOG"; exit 0; fi\n'
        'if [ "${2:-}" = "--version" ]; then case "${1:-}" in\n'
        '  "$RAVENEYE_LIB_DIR"/.raveneye-source.*/RavenEye.py) printf "%s\\n" "$TEST_STAGED_BANNER"; exit 0 ;;\n'
        '  "$RAVENEYE_LIB_DIR"/RavenEye.py) printf "%s\\n" "$TEST_ACTIVE_BANNER"; exit 0 ;;\n'
        'esac; fi\n'
        'exec "$REAL_PYTHON" "$@"\n',
        encoding="utf-8",
    )
    fake_python.chmod(0o755)
    env = os.environ.copy()
    env.update({
        "HOME": str(tmp_path / "home"),
        # Existing assertions check Portuguese. Exercise the default separately.
        "RAVENEYE_LANG": "pt",
        # Keep package managers out of the default fake environment so tests
        # can never alter the host OS. Individual cases add a fake manager.
        "PATH": str(fake_bin) + os.pathsep + str(tools_bin),
        "PYTHON": str(fake_python),
        "REAL_PYTHON": sys.executable,
        "TEST_STAGED_BANNER": f"RavenEye {VERSION}",
        "TEST_ACTIVE_BANNER": f"RavenEye {VERSION}",
        "PYTHON_LOG": str(tmp_path / "python.log"),
        "PIP_REQUIREMENTS_LOG": str(tmp_path / "pip-requirements.log"),
        "RAVENEYE_BIN_DIR": str(tmp_path / "home" / ".local" / "bin"),
        "RAVENEYE_LIB_DIR": str(tmp_path / "home" / ".local" / "share" / "raveneye"),
        "RAVENEYE_SYSTEM_BIN_DIR": str(tmp_path / "system-bin"),
        "SUDO_LOG": str(sudo_log),
        "TMPDIR": str(tmp_path),
    })
    os_release = tmp_path / "os-release"
    os_release.write_text('ID=unknown\nPRETTY_NAME="Test Unix"\n', encoding="utf-8")
    env["RAVENEYE_OS_RELEASE_FILE"] = str(os_release)
    return env


def _configure_fake_system_chromium(tmp_path: Path, env: dict[str, str]) -> Path:
    fake_bin = Path(env["PATH"].split(os.pathsep)[0])
    chromium = fake_bin / "chromium"
    stub = tmp_path / "chromium.stub"
    stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    env["CHROMIUM_STUB"] = str(stub)
    env["SYSTEM_CHROMIUM_PATH"] = str(chromium)
    return chromium


def _run(script: str, env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["sh", str(ROOT / "installer" / script), *args],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        timeout=90,
        check=False,
    )


def test_install_dry_run_has_no_files_or_sudo_calls(tmp_path):
    env = _env(tmp_path)
    result = _run("install.sh", env, "--dry-run")
    assert result.returncode == 0, result.stderr
    assert "Modo dry-run" in result.stdout
    assert not Path(env["RAVENEYE_BIN_DIR"]).exists()
    assert not Path(env["RAVENEYE_LIB_DIR"]).exists()
    assert not Path(env["RAVENEYE_SYSTEM_BIN_DIR"]).exists()
    assert not Path(env["SUDO_LOG"]).exists()


def test_termux_dry_run_reports_static_mode_without_installing_packages(tmp_path):
    env = _env(tmp_path)
    env["PREFIX"] = "/data/data/com.termux/files/usr"
    env["TERMUX_VERSION"] = "0.118"
    pkg_log = tmp_path / "pkg.log"
    pkg = Path(env["PATH"].split(os.pathsep)[0]) / "pkg"
    pkg.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$PKG_LOG"\nexit 0\n', encoding="utf-8")
    pkg.chmod(0o755)
    env["PKG_LOG"] = str(pkg_log)

    result = _run("install.sh", env, "--dry-run")

    assert result.returncode == 0, result.stderr
    assert "Ambiente: Termux" in result.stdout
    assert "runtime estático" in result.stdout or "headless é opcional" in result.stdout
    assert not pkg_log.exists()


def test_termux_install_filters_uvloop_and_skips_unsupported_headless(tmp_path):
    env = _env(tmp_path)
    prefix = str(tmp_path / "data" / "data" / "com.termux" / "files" / "usr")
    env["PREFIX"] = prefix
    env["TERMUX_VERSION"] = "0.118"
    env.pop("RAVENEYE_BIN_DIR")
    env.pop("RAVENEYE_LIB_DIR")
    pkg_log = tmp_path / "pkg.log"
    pkg = Path(env["PATH"].split(os.pathsep)[0]) / "pkg"
    pkg.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$*" >> "$PKG_LOG"\nexit 0\n',
        encoding="utf-8",
    )
    pkg.chmod(0o755)
    env["PKG_LOG"] = str(pkg_log)

    result = _run("install.sh", env)

    assert result.returncode == 0, result.stderr
    assert pkg_log.read_text(encoding="utf-8").splitlines() == [
        "install -y clang make pkg-config rust openssl libffi libxml2 libxslt "
        "libjpeg-turbo libpng freetype libwebp littlecms"
    ]
    requirements = Path(env["PIP_REQUIREMENTS_LOG"]).read_text(encoding="utf-8")
    assert not re.search(r"(?m)^uvloop[><=~]", requirements)
    python_calls = Path(env["PYTHON_LOG"]).read_text(encoding="utf-8")
    assert "-m playwright install chromium" not in python_calls
    assert "chromium_runtime_smoke" not in python_calls
    assert Path(prefix, "bin", "raven").is_file()
    assert Path(prefix, "share", "raveneye", ".raveneye-install").is_file()
    assert not Path(env["RAVENEYE_SYSTEM_BIN_DIR"], "raven").exists()
    assert "Termux não usa o Chromium Linux do Playwright" in result.stderr


def test_install_is_repeatable_and_launcher_sidecar_points_to_library(tmp_path):
    env = _env(tmp_path)
    for _ in range(2):
        result = _run("install.sh", env)
        assert result.returncode == 0, result.stderr
    bin_dir = Path(env["RAVENEYE_BIN_DIR"])
    lib_dir = Path(env["RAVENEYE_LIB_DIR"])
    system_dir = Path(env["RAVENEYE_SYSTEM_BIN_DIR"])
    assert (lib_dir / ".raveneye-install").read_text(encoding="utf-8").startswith("RavenEye")
    assert not (lib_dir / "raveneye.log").exists()
    assert (bin_dir / "raven.home").read_text(encoding="utf-8").strip() == str(lib_dir)
    assert (system_dir / "raven.home").read_text(encoding="utf-8").strip() == str(lib_dir)
    result = subprocess.run([str(bin_dir / "raven"), "--version"], env=env, text=True, capture_output=True, timeout=20)
    assert result.returncode == 0, result.stderr
    calls = Path(env["SUDO_LOG"]).read_text(encoding="utf-8").splitlines()
    assert len(calls) == 10
    python_calls = Path(env["PYTHON_LOG"]).read_text(encoding="utf-8")
    assert python_calls.count("-m pip install") == 2
    assert python_calls.count("-m playwright install chromium\n") == 2


def test_arch_installs_native_chromium_with_pacman_and_never_calls_apt(tmp_path):
    env = _env(tmp_path)
    Path(env["RAVENEYE_OS_RELEASE_FILE"]).write_text('ID=archcraft\nID_LIKE=arch\n', encoding="utf-8")
    fake_bin = Path(env["PATH"].split(os.pathsep)[0])
    _configure_fake_system_chromium(tmp_path, env)
    pacman_log = tmp_path / "pacman.log"
    pacman = fake_bin / "pacman"
    pacman.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$*" >> "$PACMAN_LOG"\ncp "$CHROMIUM_STUB" "$SYSTEM_CHROMIUM_PATH"\nchmod +x "$SYSTEM_CHROMIUM_PATH"\nexit "${PACMAN_EXIT_CODE:-0}"\n',
        encoding="utf-8",
    )
    pacman.chmod(0o755)
    apt_log = tmp_path / "apt.log"
    apt = fake_bin / "apt-get"
    apt.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$APT_LOG"\nexit 0\n', encoding="utf-8")
    apt.chmod(0o755)
    env["PACMAN_LOG"] = str(pacman_log)
    env["APT_LOG"] = str(apt_log)

    result = _run("install.sh", env)

    assert result.returncode == 0, result.stderr
    calls = pacman_log.read_text(encoding="utf-8").splitlines()
    assert len(calls) == 1
    assert calls[0] == "-S --needed chromium"
    assert Path(env["SYSTEM_CHROMIUM_PATH"]).is_file()
    python_calls = Path(env["PYTHON_LOG"]).read_text(encoding="utf-8")
    assert "-m playwright install chromium\n" not in python_calls
    assert "--with-deps" not in python_calls
    assert not apt_log.exists()


def test_existing_native_chromium_skips_system_package_install(tmp_path):
    env = _env(tmp_path)
    Path(env["RAVENEYE_OS_RELEASE_FILE"]).write_text('ID=archcraft\nID_LIKE=arch\n', encoding="utf-8")
    chromium = _configure_fake_system_chromium(tmp_path, env)
    shutil.copy(env["CHROMIUM_STUB"], chromium)
    chromium.chmod(0o755)
    pacman_log = tmp_path / "pacman.log"
    pacman = Path(env["PATH"].split(os.pathsep)[0]) / "pacman"
    pacman.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$PACMAN_LOG"\nexit 0\n', encoding="utf-8")
    pacman.chmod(0o755)
    env["PACMAN_LOG"] = str(pacman_log)

    result = _run("install.sh", env)

    assert result.returncode == 0, result.stderr
    assert "Chromium nativo encontrado" in result.stdout
    assert not pacman_log.exists()
    python_calls = Path(env["PYTHON_LOG"]).read_text(encoding="utf-8")
    assert "-m playwright install chromium\n" not in python_calls


@pytest.mark.parametrize(
    "os_release",
    [
        'ID=ubuntu\nID_LIKE=debian\n',
        'ID=pop\nID_LIKE="ubuntu debian"\n',
    ],
)
def test_apt_system_uses_playwright_with_deps(tmp_path, os_release):
    env = _env(tmp_path)
    Path(env["RAVENEYE_OS_RELEASE_FILE"]).write_text(os_release, encoding="utf-8")
    apt = Path(env["PATH"].split(os.pathsep)[0]) / "apt-get"
    apt.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    apt.chmod(0o755)

    result = _run("install.sh", env)

    assert result.returncode == 0, result.stderr
    python_calls = Path(env["PYTHON_LOG"]).read_text(encoding="utf-8")
    assert "-m playwright install --with-deps chromium\n" in python_calls


def test_fedora_uses_dnf_for_native_chromium_and_never_calls_apt(tmp_path):
    env = _env(tmp_path)
    Path(env["RAVENEYE_OS_RELEASE_FILE"]).write_text('ID=fedora\nID_LIKE="rhel fedora"\n', encoding="utf-8")
    fake_bin = Path(env["PATH"].split(os.pathsep)[0])
    _configure_fake_system_chromium(tmp_path, env)
    dnf_log = tmp_path / "dnf.log"
    dnf = fake_bin / "dnf"
    dnf.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$*" >> "$DNF_LOG"\ncp "$CHROMIUM_STUB" "$SYSTEM_CHROMIUM_PATH"\nchmod +x "$SYSTEM_CHROMIUM_PATH"\nexit 0\n',
        encoding="utf-8",
    )
    dnf.chmod(0o755)
    apt_log = tmp_path / "apt.log"
    apt = fake_bin / "apt-get"
    apt.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$APT_LOG"\nexit 0\n', encoding="utf-8")
    apt.chmod(0o755)
    env["DNF_LOG"] = str(dnf_log)
    env["APT_LOG"] = str(apt_log)

    result = _run("install.sh", env)

    assert result.returncode == 0, result.stderr
    dnf_call = dnf_log.read_text(encoding="utf-8").splitlines()[0]
    assert dnf_call == "install chromium"
    assert not apt_log.exists()
    assert "-m playwright install chromium\n" not in Path(env["PYTHON_LOG"]).read_text(encoding="utf-8")


def test_opensuse_uses_zypper_for_chromium_libraries(tmp_path):
    env = _env(tmp_path)
    Path(env["RAVENEYE_OS_RELEASE_FILE"]).write_text('ID=opensuse-tumbleweed\nID_LIKE="suse opensuse"\n', encoding="utf-8")
    fake_bin = Path(env["PATH"].split(os.pathsep)[0])
    _configure_fake_system_chromium(tmp_path, env)
    zypper_log = tmp_path / "zypper.log"
    zypper = fake_bin / "zypper"
    zypper.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$*" >> "$ZYPPER_LOG"\ncp "$CHROMIUM_STUB" "$SYSTEM_CHROMIUM_PATH"\nchmod +x "$SYSTEM_CHROMIUM_PATH"\nexit 0\n',
        encoding="utf-8",
    )
    zypper.chmod(0o755)
    env["ZYPPER_LOG"] = str(zypper_log)

    result = _run("install.sh", env)

    assert result.returncode == 0, result.stderr
    zypper_call = zypper_log.read_text(encoding="utf-8").splitlines()[0]
    assert zypper_call == "install chromium"
    assert "-m playwright install chromium\n" not in Path(env["PYTHON_LOG"]).read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("os_release", "manager", "expected_call"),
    [
        ('ID=alpine\nID_LIKE="alpine"\n', "apk", "add chromium gcompat"),
        ('ID=void\nID_LIKE="void"\n', "xbps-install", "-S chromium"),
        ('ID=gentoo\nID_LIKE="gentoo"\n', "emerge", "--ask --oneshot www-client/chromium"),
        ('ID=solus\nID_LIKE="solus"\n', "eopkg", "install chromium"),
    ],
)
def test_linux_package_adapters_install_native_chromium(tmp_path, os_release, manager, expected_call):
    env = _env(tmp_path)
    Path(env["RAVENEYE_OS_RELEASE_FILE"]).write_text(os_release, encoding="utf-8")
    fake_bin = Path(env["PATH"].split(os.pathsep)[0])
    _configure_fake_system_chromium(tmp_path, env)
    manager_log = tmp_path / f"{manager}.log"
    command = fake_bin / manager
    command.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$*" >> "$MANAGER_LOG"\n'
        'cp "$CHROMIUM_STUB" "$SYSTEM_CHROMIUM_PATH"\n'
        'chmod +x "$SYSTEM_CHROMIUM_PATH"\nexit 0\n',
        encoding="utf-8",
    )
    command.chmod(0o755)
    env["MANAGER_LOG"] = str(manager_log)

    result = _run("install.sh", env)

    assert result.returncode == 0, result.stderr
    assert manager_log.read_text(encoding="utf-8").splitlines() == [expected_call]
    assert Path(env["SYSTEM_CHROMIUM_PATH"]).is_file()
    assert "-m playwright install chromium\n" not in Path(env["PYTHON_LOG"]).read_text(encoding="utf-8")


def test_native_browser_package_failure_falls_back_to_playwright(tmp_path):
    env = _env(tmp_path)
    Path(env["RAVENEYE_OS_RELEASE_FILE"]).write_text('ID=archcraft\nID_LIKE=arch\n', encoding="utf-8")
    pacman = Path(env["PATH"].split(os.pathsep)[0]) / "pacman"
    pacman.write_text("#!/bin/sh\nexit 42\n", encoding="utf-8")
    pacman.chmod(0o755)

    result = _run("install.sh", env)

    assert result.returncode == 0, result.stderr
    assert "tentando o Chromium do Playwright" in result.stderr
    assert "-m playwright install chromium\n" in Path(env["PYTHON_LOG"]).read_text(encoding="utf-8")


def test_browserless_unix_installs_static_runtime_when_headless_is_unavailable(tmp_path):
    env = _env(tmp_path)
    env["FAIL_BROWSER_SMOKE"] = "1"

    result = _run("install.sh", env)

    lib_dir = Path(env["RAVENEYE_LIB_DIR"])
    assert result.returncode == 0, result.stderr
    assert (lib_dir / ".raveneye-install").is_file()
    assert (lib_dir / "RavenEye.py").is_file()
    assert not (lib_dir / ".playwright-browsers").exists()
    assert "estático e outros módulos continuam disponíveis" in result.stderr
    assert "Renderização headless não disponível" in result.stdout


def test_package_manager_and_browser_failures_leave_core_install_available(tmp_path):
    env = _env(tmp_path)
    Path(env["RAVENEYE_OS_RELEASE_FILE"]).write_text('ID=archcraft\nID_LIKE=arch\n', encoding="utf-8")
    lib_dir = Path(env["RAVENEYE_LIB_DIR"])
    vendor = lib_dir / "_vendor"
    vendor.mkdir(parents=True)
    vendor_sentinel = vendor / "previous-vendor.txt"
    vendor_sentinel.write_text("previous vendor\n", encoding="utf-8")
    source = lib_dir / "RavenEye.py"
    source.write_text("previous source\n", encoding="utf-8")
    marker = lib_dir / ".raveneye-install"
    marker.write_text("RavenEye previous\n", encoding="utf-8")
    browser_dir = lib_dir / ".playwright-browsers"
    browser_dir.mkdir()
    browser_sentinel = browser_dir / "previous-browser.txt"
    browser_sentinel.write_text("previous browser\n", encoding="utf-8")
    fake_bin = Path(env["PATH"].split(os.pathsep)[0])
    pacman = fake_bin / "pacman"
    pacman.write_text("#!/bin/sh\nexit 42\n", encoding="utf-8")
    pacman.chmod(0o755)
    env["FAIL_BROWSER_SMOKE"] = "1"

    result = _run("install.sh", env)

    assert result.returncode == 0, result.stderr
    assert "instalação seguirá sem renderização JS" in result.stderr
    assert "-m playwright install chromium\n" in Path(env["PYTHON_LOG"]).read_text(encoding="utf-8")
    assert not vendor_sentinel.exists()
    assert source.read_text(encoding="utf-8") != "previous source\n"
    assert marker.read_text(encoding="utf-8") == f"RavenEye {VERSION}\n"
    assert browser_sentinel.read_text(encoding="utf-8") == "previous browser\n"


def test_installer_retries_safe_empty_vendor_directory_after_failed_attempt(tmp_path):
    env = _env(tmp_path)
    vendor = Path(env["RAVENEYE_LIB_DIR"]) / "_vendor"
    vendor.mkdir(parents=True)

    result = _run("install.sh", env)

    assert result.returncode == 0, result.stderr
    assert (Path(env["RAVENEYE_LIB_DIR"]) / ".raveneye-install").is_file()
    assert (Path(env["RAVENEYE_LIB_DIR"]) / "_vendor").is_dir()


def test_install_handles_spaces_and_apostrophes_without_shell_interpolation(tmp_path):
    env = _env(tmp_path)
    special = tmp_path / "with spaces and ' quote"
    env["RAVENEYE_BIN_DIR"] = str(special / "bin")
    env["RAVENEYE_LIB_DIR"] = str(special / "share" / "raveneye")
    env["RAVENEYE_SYSTEM_BIN_DIR"] = str(special / "system-bin")
    result = _run("install.sh", env)
    assert result.returncode == 0, result.stderr
    assert (special / "bin" / "raven.home").read_text(encoding="utf-8").strip() == str(special / "share" / "raveneye")


def test_failed_pip_keeps_previously_active_vendor_tree(tmp_path):
    env = _env(tmp_path)
    lib_dir = Path(env["RAVENEYE_LIB_DIR"])
    vendor = lib_dir / "_vendor"
    vendor.mkdir(parents=True)
    (lib_dir / ".raveneye-install").write_text("RavenEye 6.6.6\n", encoding="utf-8")
    sentinel = vendor / "previous-install.txt"
    sentinel.write_text("previous", encoding="utf-8")
    previous = lib_dir / "raveneye" / "core" / "orchestrator.py"
    previous.parent.mkdir(parents=True, exist_ok=True)
    previous.write_text("old source", encoding="utf-8")
    old_source = lib_dir / "RavenEye.py"
    old_source.write_text("previous source revision\n", encoding="utf-8")
    fake_python = tmp_path / "python-fail-pip"
    fake_python.write_text(
        '#!/bin/sh\nif [ "${1:-}" = "-m" ] && [ "${2:-}" = "pip" ]; then exit 42; fi\nexec "$REAL_PYTHON" "$@"\n',
        encoding="utf-8",
    )
    fake_python.chmod(0o755)
    env["PYTHON"] = str(fake_python)
    env["REAL_PYTHON"] = sys.executable
    result = _run("install.sh", env)
    assert result.returncode != 0
    assert sentinel.read_text(encoding="utf-8") == "previous"
    assert previous.read_text(encoding="utf-8") == "old source"
    assert old_source.read_text(encoding="utf-8") == "previous source revision\n"


def test_failed_playwright_install_keeps_core_install_and_preserves_old_browser(tmp_path):
    env = _env(tmp_path)
    lib_dir = Path(env["RAVENEYE_LIB_DIR"])
    vendor = lib_dir / "_vendor"
    vendor.mkdir(parents=True)
    vendor_sentinel = vendor / "previous-install.txt"
    vendor_sentinel.write_text("previous vendor\n", encoding="utf-8")
    old_source = lib_dir / "RavenEye.py"
    old_source.write_text("previous source revision\n", encoding="utf-8")
    marker = lib_dir / ".raveneye-install"
    marker.write_text("RavenEye previous\n", encoding="utf-8")
    browser_dir = lib_dir / ".playwright-browsers"
    browser_dir.mkdir()
    browser_sentinel = browser_dir / "previous-browser.txt"
    browser_sentinel.write_text("previous browsers\n", encoding="utf-8")
    fake_python = tmp_path / "python-fail-playwright"
    fake_python.write_text(
        '#!/bin/sh\n'
        'if [ "${1:-}" = "-m" ] && [ "${2:-}" = "pip" ]; then exit 0; fi\n'
        'if [ "${1:-}" = "-m" ] && [ "${2:-}" = "playwright" ]; then exit 42; fi\n'
        'if [ "${1:-}" = "-c" ]; then case "${2:-}" in *"chromium_runtime_smoke"*) exit 47 ;; esac; exit 0; fi\n'
        'exec "$REAL_PYTHON" "$@"\n',
        encoding="utf-8",
    )
    fake_python.chmod(0o755)
    env["PYTHON"] = str(fake_python)
    env["REAL_PYTHON"] = sys.executable

    result = _run("install.sh", env)

    assert result.returncode == 0, result.stderr
    assert "renderização JS" in result.stderr
    assert old_source.read_text(encoding="utf-8") != "previous source revision\n"
    assert marker.read_text(encoding="utf-8") == f"RavenEye {VERSION}\n"
    assert not vendor_sentinel.exists()
    assert browser_sentinel.read_text(encoding="utf-8") == "previous browsers\n"


def test_browser_launch_smoke_failure_keeps_core_install_and_old_browser(tmp_path):
    env = _env(tmp_path)
    lib_dir = Path(env["RAVENEYE_LIB_DIR"])
    vendor = lib_dir / "_vendor"
    vendor.mkdir(parents=True)
    vendor_sentinel = vendor / "previous-install.txt"
    vendor_sentinel.write_text("previous vendor\n", encoding="utf-8")
    old_source = lib_dir / "RavenEye.py"
    old_source.write_text("previous source revision\n", encoding="utf-8")
    marker = lib_dir / ".raveneye-install"
    marker.write_text("RavenEye previous\n", encoding="utf-8")
    browser_dir = lib_dir / ".playwright-browsers"
    browser_dir.mkdir()
    browser_sentinel = browser_dir / "previous-browser.txt"
    browser_sentinel.write_text("previous browsers\n", encoding="utf-8")
    fake_python = tmp_path / "python-fail-browser-launch"
    fake_python.write_text(
        '#!/bin/sh\n'
        'if [ "${1:-}" = "-m" ] && { [ "${2:-}" = "pip" ] || [ "${2:-}" = "playwright" ]; }; then exit 0; fi\n'
        'if [ "${1:-}" = "-c" ]; then case "${2:-}" in *"chromium_runtime_smoke"*) exit 47 ;; esac; exit 0; fi\n'
        'case "${1:-}" in "$RAVENEYE_LIB_DIR"/.raveneye-source.*/RavenEye.py) if [ "${2:-}" = "--version" ]; then echo "$TEST_STAGED_BANNER"; exit 0; fi ;; esac\n'
        'exec "$REAL_PYTHON" "$@"\n',
        encoding="utf-8",
    )
    fake_python.chmod(0o755)
    env["PYTHON"] = str(fake_python)
    env["REAL_PYTHON"] = sys.executable

    result = _run("install.sh", env)

    assert result.returncode == 0, result.stderr
    assert "renderização JS" in result.stderr
    assert old_source.read_text(encoding="utf-8") != "previous source revision\n"
    assert marker.read_text(encoding="utf-8") == f"RavenEye {VERSION}\n"
    assert not vendor_sentinel.exists()
    assert browser_sentinel.read_text(encoding="utf-8") == "previous browsers\n"


def test_failed_final_launcher_smoke_rolls_back_entire_install(tmp_path):
    env = _env(tmp_path)
    lib_dir = Path(env["RAVENEYE_LIB_DIR"])
    bin_dir = Path(env["RAVENEYE_BIN_DIR"])
    vendor = lib_dir / "_vendor"
    vendor.mkdir(parents=True)
    vendor_sentinel = vendor / "previous-install.txt"
    vendor_sentinel.write_text("previous vendor\n", encoding="utf-8")
    previous = lib_dir / "raveneye" / "core" / "orchestrator.py"
    previous.parent.mkdir(parents=True, exist_ok=True)
    previous.write_text("old source", encoding="utf-8")
    old_source = lib_dir / "RavenEye.py"
    old_source.write_text("previous source revision\n", encoding="utf-8")
    marker = lib_dir / ".raveneye-install"
    marker.write_text("RavenEye previous\n", encoding="utf-8")
    browser_dir = lib_dir / ".playwright-browsers"
    browser_dir.mkdir()
    browser_sentinel = browser_dir / "previous-browser.txt"
    browser_sentinel.write_text("previous browsers\n", encoding="utf-8")
    bin_dir.mkdir(parents=True)
    old_launcher = bin_dir / "raven"
    old_launcher.write_text("#!/bin/sh\nRAVENEYE_LAUNCHER=1\necho previous launcher\n", encoding="utf-8")
    old_launcher.chmod(0o755)
    old_sidecar = bin_dir / "raven.home"
    old_sidecar.write_text("previous launcher home\n", encoding="utf-8")
    fake_python = tmp_path / "python-fail-final-smoke"
    fake_python.write_text(
        '#!/bin/sh\n'
        'if [ "${1:-}" = "-m" ] && { [ "${2:-}" = "pip" ] || [ "${2:-}" = "playwright" ]; }; then exit 0; fi\n'
        'if [ "${1:-}" = "-c" ]; then exit 0; fi\n'
        'case "${1:-}" in "$RAVENEYE_LIB_DIR"/.raveneye-source.*/RavenEye.py) if [ "${2:-}" = "--version" ]; then echo "$TEST_STAGED_BANNER"; exit 0; fi ;; esac\n'
        'case "${1:-}" in "$RAVENEYE_LIB_DIR/RavenEye.py") if [ "${2:-}" = "--version" ]; then exit 43; fi ;; esac\n'
        'exec "$REAL_PYTHON" "$@"\n',
        encoding="utf-8",
    )
    fake_python.chmod(0o755)
    env["PYTHON"] = str(fake_python)
    env["REAL_PYTHON"] = sys.executable

    result = _run("install.sh", env)

    assert result.returncode != 0
    assert "teste local de inicialização" in result.stderr
    assert previous.read_text(encoding="utf-8") == "old source"
    assert old_source.read_text(encoding="utf-8") == "previous source revision\n"
    assert marker.read_text(encoding="utf-8") == "RavenEye previous\n"
    assert vendor_sentinel.read_text(encoding="utf-8") == "previous vendor\n"
    assert browser_sentinel.read_text(encoding="utf-8") == "previous browsers\n"
    assert old_launcher.read_text(encoding="utf-8") == "#!/bin/sh\nRAVENEYE_LAUNCHER=1\necho previous launcher\n"
    assert old_sidecar.read_text(encoding="utf-8") == "previous launcher home\n"


@pytest.mark.parametrize("line", [
    "# RAVENEYE_LAUNCHER=1", "RAVENEYE_LAUNCHER=10", "RAVENEYE_HOME=/PRIVATE",
    "echo RAVENEYE_HOME=", "SAVED_RAVENEYE_LAUNCHER=1",
])
def test_command_preservation_rejects_unrecognized_personal_command(tmp_path, line):
    env = _env(tmp_path)
    cmd = Path(env["RAVENEYE_BIN_DIR"]) / "raven"
    cmd.parent.mkdir(parents=True)
    content = "#!/bin/sh\n" + line + "\n"
    cmd.write_text(content)
    result = _run("install.sh", env, "--dry-run")
    assert result.returncode == 1 and "PRIVATE" not in result.stderr
    assert cmd.read_text() == content and not Path(env["SUDO_LOG"]).exists()


@pytest.mark.parametrize("item", ["raven", "raven.home", ".raveneye-install", ".raveneye-files.json"])
def test_command_preservation_refuses_hardlinked_user_files(tmp_path, item):
    env = _env(tmp_path)
    _previous_install(env)
    key = "RAVENEYE_LIB_DIR" if item.startswith(".") else "RAVENEYE_BIN_DIR"
    path = Path(env[key]) / item
    other = tmp_path / "other"
    other.hardlink_to(path)
    previous = path.read_bytes(), path.stat().st_ctime_ns
    result = _run("install.sh", env, "--dry-run")
    assert result.returncode == 1
    assert other.samefile(path) and (path.read_bytes(), path.stat().st_ctime_ns) == previous
    assert not Path(env["SUDO_LOG"]).exists()


@pytest.mark.parametrize("language,expected", [
    ("en", "The existing system command will be kept"),
    ("pt", "O comando global existente será preservado"),
    ("es", "Se conservará el comando global existente"),
    ("ru", "Существующая системная команда будет сохранена"),
])
def test_command_preservation_preview_is_localized_and_never_runs_command(tmp_path, language, expected):
    env = _env(tmp_path)
    env.update(RAVENEYE_LANG=language, PYTHON="absent", SUDO_USER="PRIVATE", SUDO_UID="0")
    cmd = Path(env["RAVENEYE_SYSTEM_BIN_DIR"]) / "raven"
    cmd.parent.mkdir()
    content = '#!/bin/sh\n# PRIVATE\n: > "$TMPDIR/invoked"\n'
    cmd.write_text(content)
    cmd.chmod(0o755)
    before = cmd.stat()
    result = _run("install.sh", env, "--dry-run")
    assert result.returncode == 0 and expected in result.stdout
    assert "PRIVATE" not in result.stdout + result.stderr
    assert not (tmp_path / "invoked").exists()
    assert not Path(env["SUDO_LOG"]).exists() and not Path(env["HOME"]).exists()
    assert cmd.read_text() == content and cmd.stat().st_ctime_ns == before.st_ctime_ns


@pytest.mark.parametrize("kind", [
    "comment", "other-profile", "multiline", "command-link", "home-link", "dangling",
    "orphan", "directory", "home-symlink",
])
def test_command_preservation_skips_unsafe_system_destinations(tmp_path, kind):
    env = _env(tmp_path)
    env["RAVENEYE_LANG"] = "en"
    folder = Path(env["RAVENEYE_SYSTEM_BIN_DIR"])
    folder.mkdir()
    cmd, location = folder / "raven", folder / "raven.home"
    external = tmp_path / "PRIVATE"
    if kind == "orphan":
        location.write_text("PRIVATE")
    elif kind == "dangling":
        cmd.symlink_to(external)
    else:
        marker = "# RAVENEYE_LAUNCHER=1" if kind == "comment" else "RAVENEYE_LAUNCHER=1"
        cmd.write_text("#!/bin/sh\n" + marker + "\nexit 0\n")
        if kind == "directory":
            location.mkdir()
        elif kind == "home-symlink":
            location.symlink_to(external)
        elif kind == "multiline":
            location.write_text(env["RAVENEYE_LIB_DIR"] + "\nPRIVATE\n")
        else:
            location.write_text(("PRIVATE" if kind == "other-profile" else env["RAVENEYE_LIB_DIR"]) + "\n")
        if kind in ("command-link", "home-link"):
            external.hardlink_to(cmd if kind == "command-link" else location)

    def snapshot():
        return {p.name: (p.lstat().st_ino, p.lstat().st_mode, p.lstat().st_ctime_ns,
                         p.read_bytes() if not p.is_symlink() and p.is_file() else None)
                for p in folder.iterdir()}

    original = snapshot()
    preview = _run("install.sh", env, "--dry-run")
    try:
        result = _run("install.sh", env)
        assert preview.returncode == result.returncode == 0
        assert snapshot() == original
    finally:
        # A regression can strip search permission from the temporary directory.
        if kind == "directory" and location.is_dir() and not location.is_symlink():
            location.chmod(0o700)
    assert not Path(env["SUDO_LOG"]).exists()
    assert "Copying the system command may require approval" not in result.stdout
    assert "System command subject to approval" not in preview.stdout
    for output in (preview.stdout, result.stderr):
        assert "will be kept" in output and "PRIVATE" not in output
    assert (Path(env["RAVENEYE_BIN_DIR"]) / "raven").is_file()
    if kind in ("dangling", "home-symlink"):
        assert not external.exists()


def _adapter_fixture(tmp_path, env, *, checksum=True):
    # Exercise the installer with inert bytes, without shipping a runnable
    # historical launcher. The checksum tool accepts only these exact bytes.
    cmd = Path(env["RAVENEYE_SYSTEM_BIN_DIR"]) / "raven"
    cmd.parent.mkdir()
    data = b'#!/bin/sh\n: > "$TMPDIR/invoked"\n# PRIVATE\n#'.ljust(1221, b'.')
    cmd.write_bytes(data)
    cmd.chmod(0o755)
    if checksum:
        (tmp_path / "fixture").write_bytes(data)
        tool = tmp_path / "fake-bin" / "sha256sum"
        tool.write_text(
            '#!/bin/sh\n: > "$TMPDIR/checksum-used"\n'
            'test "$#" = 0 || exit 1\n'
            'if test "$(cat)" != "$(cat "$TMPDIR/fixture")"; then echo "unknown  -"; exit 0; fi\n'
            'echo "cbe2af277316a14342a57d8a78e5908aa9ead1c3ae8fa7f55af92b6d3f13c41e  -"\n'
            'exit "$CHECKSUM_STATUS"\n'
        )
        tool.chmod(0o755)
        env["CHECKSUM_STATUS"] = "0"
    return cmd


@pytest.mark.parametrize("language,message", [
    ("en", "runs the entire application as the original user"),
    ("pt", "executa toda a aplicação como o usuário de origem"),
    ("es", "ejecuta toda la aplicación con la cuenta de origen"),
    ("ru", "запускает всё приложение от имени исходного пользователя"),
])
def test_legacy_adapter_notice_in_preview_and_install(tmp_path, language, message):
    env = _env(tmp_path)
    env.update(RAVENEYE_LANG=language, SUDO_USER="PRIVATE", SUDO_UID="0")
    cmd = _adapter_fixture(tmp_path, env)
    before = cmd.read_bytes(), cmd.stat().st_ctime_ns
    preview = _run("install.sh", dict(env, PYTHON="absent"), "--dry-run")
    assert preview.returncode == 0 and message in preview.stdout
    assert not Path(env["HOME"]).exists()
    installation = _run("install.sh", env)
    assert installation.returncode == 0 and message in installation.stderr
    for output in (preview.stdout, installation.stderr):
        assert "raven-system" in output and "PRIVATE" not in output
    assert (cmd.read_bytes(), cmd.stat().st_ctime_ns) == before
    assert not (tmp_path / "invoked").exists()
    assert not Path(env["SUDO_LOG"]).exists()


@pytest.mark.parametrize("mode", [
    "unknown", "modified", "missing-tool", "failed-tool", "hardlink", "symlink", "linked-directory",
])
def test_legacy_adapter_notice_requires_a_reliable_match(tmp_path, mode):
    env = _env(tmp_path)
    env["RAVENEYE_LANG"] = "en"
    cmd = _adapter_fixture(tmp_path, env, checksum=mode != "missing-tool")
    if mode == "unknown":
        cmd.write_bytes(b"# PRIVATE")
    elif mode == "modified":
        cmd.write_bytes(cmd.read_bytes()[:-1] + b"!")
    elif mode == "failed-tool":
        env["CHECKSUM_STATUS"] = "1"
    elif mode == "hardlink":
        (tmp_path / "link").hardlink_to(cmd)
    elif mode == "symlink":
        cmd.symlink_to(cmd.rename(tmp_path / "external"))
    elif mode == "linked-directory":
        cmd.parent.symlink_to(cmd.parent.rename(tmp_path / "external"), target_is_directory=True)
    original = cmd.read_bytes(), cmd.stat().st_ctime_ns
    result = _run("install.sh", env, "--dry-run")
    if mode == "linked-directory":
        assert result.returncode == 1 and "symbolic link" in result.stderr
    else:
        assert result.returncode == 0 and "could not be identified" in result.stdout
    assert "raven-system" not in result.stdout and "PRIVATE" not in result.stdout + result.stderr
    assert (cmd.read_bytes(), cmd.stat().st_ctime_ns) == original
    assert not (tmp_path / "invoked").exists() and not Path(env["SUDO_LOG"]).exists()
    if mode in {"hardlink", "symlink", "linked-directory", "unknown"}:
        assert not (tmp_path / "checksum-used").exists()


def test_install_refuses_foreign_launcher_and_protected_library_path(tmp_path):
    env = _env(tmp_path)
    bin_dir = Path(env["RAVENEYE_BIN_DIR"])
    bin_dir.mkdir(parents=True)
    foreign = bin_dir / "raven"
    foreign.write_text("#!/bin/sh\necho foreign\n", encoding="utf-8")
    result = _run("install.sh", env)
    assert result.returncode != 0
    assert foreign.read_text(encoding="utf-8") == "#!/bin/sh\necho foreign\n"
    assert not Path(env["RAVENEYE_LIB_DIR"]).exists()

    env = _env(tmp_path / "unsafe")
    env["RAVENEYE_LIB_DIR"] = "/"
    result = _run("install.sh", env, "--dry-run")
    assert result.returncode != 0
    assert "protegido" in result.stderr


def test_installer_archive_excludes_runtime_secrets_and_dork_files():
    script = (ROOT / "installer" / "install.sh").read_text(encoding="utf-8")
    for excluded in (
        "--exclude='.env'",
        "--exclude='raven_eye_config.json*'",
        "--exclude='*.log'",
        "--exclude='./RavenEye_dorks_*.txt'",
        "--exclude='./RavenEye_dorks_resultados_*.txt'",
    ):
        assert script.count(excluded) == 1  # Both tar modes use archive_source.


@pytest.mark.parametrize("tar_mode", ["native", "portable"])
def test_upgrade_excludes_private_files_from_source_and_inventory(tmp_path, tar_mode):
    """Exercise both archive commands against a disposable source and installation."""
    env = _env(tmp_path)
    _previous_install(env)
    source = tmp_path / "source"
    shutil.copytree(ROOT / "installer", source / "installer")
    (source / "RavenEye.py").write_text("# fixture")
    (source / ".env.example").write_text("PUBLIC=")
    public = {"raveneye/reports/pdf.py", "raveneye_pkg/doctor.py"}
    for name in public:
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("# public module")
    if tar_mode == "portable":
        tar = tmp_path / "fake-bin" / "tar"
        tar.write_text('#!/bin/sh\nif [ "$1" = --help ]; then exit 0; fi\n'
                       'exec "$SYSTEM_TAR" "$@"\n')
        tar.chmod(0o755)
        env["SYSTEM_TAR"] = shutil.which("bsdtar") or str(tmp_path / "system-tools" / "tar")
    root = Path(env["RAVENEYE_LIB_DIR"])
    private = [".env.local", ".env.production", ".env~", "raven_eye_config.json.bak",
               "raven_eye_config.json~", "raveneye_audit_log.txt.1", "events.jsonl",
               "session/.raveneye-export-example/report.txt",
               "events.jsonl.1", "session/records.jsonl.gz", "cache.sqlite", "cache.sqlite-wal",
               "db.sqlite3-journal", "personal.sqlite3.bak", "custom.db", "custom.db-shm",
               "activity.LoG", "logs/trace.JSONL.1", "profile.Db", "profile.Db-wal",
               "session.sQLite-shm", "session.SQLite3-journal", "storage.db~", "state.jsonl~",
               ".ENV.local", "Reports/private.txt", "Data/notes.txt", "RAVEN_EYE_CONFIG.JSON.bak"]
    for name in private:
        for directory, content in ((source, b"checkout"), (root, b"previous")):
            path = directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
    (source / ".env.test").write_bytes(b"source only")
    result = subprocess.run(["sh", str(source / "installer/install.sh")], env=env,
                            cwd=source, text=True, capture_output=True, timeout=90)
    assert result.returncode == 0, result.stderr
    inventory = json.loads((root / ".raveneye-files.json").read_text())
    assert (root / ".env.example").read_text() == "PUBLIC="
    assert ".env.example" in inventory
    assert public.issubset(inventory)
    assert all((root / name).read_text() == "# public module" for name in public)
    assert not set(private).intersection(inventory)
    assert not (root / ".env.test").exists()
    assert all((root / name).read_bytes() == b"previous" for name in private)
    result = _run("uninstall.sh", env, "-y")
    assert result.returncode == 0, result.stderr
    assert not (root / ".env.example").exists()
    assert all((root / name).read_bytes() == b"previous" for name in private)
    assert all((source / name).read_bytes() == b"checkout" for name in private)


def test_installer_includes_every_declared_dependency_and_chromium_smoke():
    script = (ROOT / "installer" / "install.sh").read_text(encoding="utf-8")
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    declared: set[str] = set()
    for section_name in (
        "tool.poetry.dependencies", "tool.poetry.group.dev.dependencies",
    ):
        start = project.index(f"[{section_name}]")
        section = project[start:].split("\n[", 1)[0]
        declared.update(
            name.lower().replace("-", "").replace("_", "").replace(".", "")
            for name in re.findall(r"(?m)^([A-Za-z0-9_.-]+)\s*=\s*['\"]", section)
            if name.lower() != "python"
        )
    installer_names = {
        name.lower().replace("-", "").replace("_", "").replace(".", "")
        for name in re.findall(
            r"(?m)^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:>=|==|~=|<=|!=)",
            script,
        )
    }

    assert declared <= installer_names
    assert 'playwright = ">=1.48,<2"' in project
    assert "playwright>=1.48,<2" in script
    for required in (
        "pydantic", "pyyaml", "lxml", "reportlab", "pillow",
        "playwright", "asyncssh", "aioftp", "aiosmtplib", "motor", "asyncpg",
        "aiomysql", "smbprotocol", "uvloop",
    ):
        assert required in installer_names
    assert "run_chromium_smoke_test \"$SOURCE_STAGE\"" in script
    browser_runtime = (ROOT / "raveneye" / "core" / "browser.py").read_text(encoding="utf-8")
    assert "chromium_runtime_smoke" in browser_runtime
    assert "RavenEye local smoke" in browser_runtime
    assert "-m playwright install chromium" in script


def test_doctor_maps_every_runtime_distribution_to_an_import_module():
    import tomllib

    from raveneye_pkg.doctor import RUNTIME_IMPORTS_BY_DISTRIBUTION

    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    canonical = lambda name: re.sub(r"[-_.]+", "-", name).lower()
    runtime = {
        canonical(name)
        for name in project["tool"]["poetry"]["dependencies"]
        if name != "python"
    }
    mapped = {canonical(name) for name in RUNTIME_IMPORTS_BY_DISTRIBUTION}

    assert runtime == mapped
    assert all(modules and all(isinstance(module, str) for module in modules)
               for modules in RUNTIME_IMPORTS_BY_DISTRIBUTION.values())


def test_uninstall_dry_run_and_foreign_destination_are_non_destructive(tmp_path):
    env = _env(tmp_path)
    assert _run("install.sh", env).returncode == 0
    bin_dir = Path(env["RAVENEYE_BIN_DIR"])
    lib_dir = Path(env["RAVENEYE_LIB_DIR"])
    launcher_hash = (bin_dir / "raven").read_bytes()
    marker_hash = (lib_dir / ".raveneye-install").read_bytes()

    result = _run("uninstall.sh", env, "--dry-run")
    assert result.returncode == 0, result.stderr
    assert (bin_dir / "raven").read_bytes() == launcher_hash
    assert (lib_dir / ".raveneye-install").read_bytes() == marker_hash

    env["RAVENEYE_LIB_DIR"] = str(tmp_path / "foreign")
    foreign = Path(env["RAVENEYE_LIB_DIR"])
    foreign.mkdir()
    (foreign / "keep.txt").write_text("keep", encoding="utf-8")
    result = _run("uninstall.sh", env, "-y")
    assert result.returncode != 0
    assert (foreign / "keep.txt").read_text(encoding="utf-8") == "keep"


def test_uninstall_is_repeatable_and_refuses_symlinked_library(tmp_path):
    env = _env(tmp_path)
    assert _run("install.sh", env).returncode == 0
    result = _run("uninstall.sh", env, "-y")
    assert result.returncode == 0, result.stderr
    assert not Path(env["RAVENEYE_BIN_DIR"], "raven").exists()
    assert not Path(env["RAVENEYE_BIN_DIR"], "raven.home").exists()
    assert not Path(env["RAVENEYE_LIB_DIR"]).exists()
    repeated = _run("uninstall.sh", env, "-y")
    assert repeated.returncode == 0, repeated.stderr

    other = tmp_path / "outside"
    other.mkdir()
    (other / ".raveneye-install").write_text("RavenEye 6.6.6\n", encoding="utf-8")
    (other / "keep.txt").write_text("keep", encoding="utf-8")
    link_home = tmp_path / "linked-home"
    (link_home / ".local" / "share").mkdir(parents=True)
    linked_lib = link_home / ".local" / "share" / "raveneye"
    linked_lib.symlink_to(other, target_is_directory=True)
    env["HOME"] = str(link_home)
    env["RAVENEYE_BIN_DIR"] = str(link_home / ".local" / "bin")
    env["RAVENEYE_LIB_DIR"] = str(linked_lib)
    blocked = _run("uninstall.sh", env, "-y")
    assert blocked.returncode != 0
    assert (other / "keep.txt").read_text(encoding="utf-8") == "keep"


def test_upgrade_removes_only_obsolete_distribution_files(tmp_path):
    env = _env(tmp_path)
    assert _run("install.sh", env).returncode == 0
    root = Path(env["RAVENEYE_LIB_DIR"])
    retired = root / "raveneye" / "core" / "orchestrator.py"
    custom = retired.with_name("custom.py")
    for path in (retired, custom):
        path.write_text("# previous installation", encoding="utf-8")
    result = _run("install.sh", env)
    assert result.returncode == 0, result.stderr
    assert not retired.exists()
    assert custom.read_text(encoding="utf-8") == "# previous installation"


def test_uninstall_only_removes_unmodified_distribution_files(tmp_path):
    env = _env(tmp_path)
    assert _run("install.sh", env).returncode == 0
    root = Path(env["RAVENEYE_LIB_DIR"])
    paths = ["raven_eye_config.json", "reports/saved.txt", "data/db.sqlite", "raveneye.log",
             "raveneye/core/personal.py", "README.md", "raveneye.db", ".env"]
    for name in paths:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"user data")
    result = _run("uninstall.sh", env, "-y")
    assert result.returncode == 0, result.stderr
    assert all((root / name).read_bytes() == b"user data" for name in paths)
    assert not (root / "RavenEye.py").exists()
    assert str(root) in result.stdout
    assert _run("uninstall.sh", env, "-y").returncode == 0


def test_failed_restore_keeps_backup_and_identifies_it(tmp_path):
    env = _env(tmp_path)
    lib_dir = Path(env["RAVENEYE_LIB_DIR"])
    vendor = lib_dir / "_vendor"
    vendor.mkdir(parents=True)
    (vendor / "old.txt").write_text("previous installation")
    (lib_dir / ".raveneye-install").write_text("RavenEye 6.6.6\n")
    python = Path(env["PYTHON"])
    original = python.read_text()
    python.write_text(original.replace(
        "#!/bin/sh\n",
        '#!/bin/sh\nif [ "$1" = "$RAVENEYE_LIB_DIR/RavenEye.py" ]; then exit 41; fi\n', 1))
    wrapper = tmp_path / "fake-bin" / "mv"
    wrapper.write_text(
        '#!/bin/sh\ncase "$1" in */.raveneye-vendor-backup.*) exit 42 ;; esac\n'
        'exec "$REAL_MV" "$@"\n'
    )
    wrapper.chmod(0o755)
    env["REAL_MV"] = shutil.which("mv")
    result = _run("install.sh", env)
    assert result.returncode != 0
    backups = list(lib_dir.glob(".raveneye-vendor-backup.*"))
    assert len(backups) == 1 and (backups[0] / "old.txt").read_text() == "previous installation"
    assert str(backups[0]) in result.stderr
    assert not (lib_dir / ".raveneye-install.lock").exists()


def test_uninstall_rejects_indirect_or_escaping_inventory(tmp_path):
    env = _env(tmp_path)
    assert _run("install.sh", env).returncode == 0
    lib = Path(env["RAVENEYE_LIB_DIR"])
    manifest = lib / ".raveneye-files.json"
    outside = lib.parent / "outside"
    outside.write_text("keep")
    manifest.write_text('{"../outside": "invalid"}')
    assert _run("uninstall.sh", env, "-y").returncode != 0
    assert (lib / "RavenEye.py").is_file()
    assert (Path(env["RAVENEYE_BIN_DIR"]) / "raven").is_file()
    manifest.unlink()
    manifest.symlink_to(outside)
    assert _run("uninstall.sh", env, "-y").returncode != 0
    assert outside.read_text() == "keep"


@pytest.mark.parametrize("key", ["RAVENEYE_BIN_DIR", "RAVENEYE_LIB_DIR", "RAVENEYE_SYSTEM_BIN_DIR"])
@pytest.mark.parametrize("kind", ["parent", "trailing", "repeated", "file"])
def test_install_preview_rejects_ambiguous_destinations(tmp_path, key, kind):
    env = _env(tmp_path)
    real = tmp_path / "existing"
    real.mkdir()
    original = real / "keep"
    original.write_bytes(b"untouched")
    shortcut = tmp_path / "shortcut"
    shortcut.symlink_to(real, target_is_directory=True)
    env[key] = {"parent": f"{shortcut}/missing/sub", "trailing": f"{shortcut}/",
                "repeated": f"{real}//sub", "file": str(original)}[kind]
    result = _run("install.sh", env, "--dry-run")
    assert result.returncode == 1 and result.stderr
    assert list(real.iterdir()) == [original] and original.read_bytes() == b"untouched"
    assert not Path(env["SUDO_LOG"]).exists()


@pytest.mark.parametrize("entry", ["git-file", "git-directory", "orphan", "folder"])
def test_install_preview_preserves_source_and_unrelated_sidecars(tmp_path, entry):
    env = _env(tmp_path)
    root = Path(env["RAVENEYE_LIB_DIR"])
    command = Path(env["RAVENEYE_BIN_DIR"])
    if entry.startswith("git"):
        (root / "raveneye_pkg").mkdir(parents=True)
        (root / "raveneye_pkg/constants.py").touch()
        (root / "RavenEye.py").write_text("local edits")
        (root / ".raveneye-install").write_text("RavenEye 6.6.6\n")
        if entry == "git-file":
            (root / ".git").write_text("gitdir: elsewhere\n")
        else:
            (root / ".git").mkdir()
    else:
        command.mkdir(parents=True)
        if entry == "orphan":
            (command / "raven.home").write_text("local edits")
        else:
            (command / "raven").write_text("RAVENEYE_LAUNCHER=1\n")
            (command / "raven.home").mkdir()
    result = _run("install.sh", env, "--dry-run")
    assert result.returncode == 1 and result.stderr
    assert not Path(env["SUDO_LOG"]).exists()
    if entry.startswith("git"):
        assert (root / "RavenEye.py").read_text() == "local edits"
    elif entry == "orphan":
        assert (command / "raven.home").read_text() == "local edits"
    else:
        assert (command / "raven.home").is_dir()


@pytest.mark.parametrize("language,usage,preview,unsafe,unknown", [
    ("pt", "Uso", "Modo dry-run", "link simbólico", "Opção desconhecida"),
    ("en", "Usage", "Dry run", "symbolic link", "Unknown option"),
    ("es", "Uso", "Simulación", "enlace simbólico", "Opción desconocida"),
    ("ru", "Использование", "Предварительная проверка", "символическ", "Неизвестный параметр"),
])
def test_local_install_preview_in_four_languages(tmp_path, language, usage, preview, unsafe, unknown):
    env = _env(tmp_path)
    env["RAVENEYE_LANG"] = language
    help_result = _run("install.sh", env, "--help")
    assert help_result.returncode == 0 and usage in help_result.stdout
    invalid = _run("install.sh", env, "--PRIVATE=untrusted")
    assert invalid.returncode == 2 and unknown in invalid.stderr and "PRIVATE" not in invalid.stderr
    result = _run("install.sh", env, "--dry-run")
    assert result.returncode == 0 and preview in result.stdout
    if language != "pt":
        assert "Gerenciador detectado" not in result.stdout and "nenhuma ação" not in result.stdout
        assert "Variáveis de ambiente" not in help_result.stdout
    shortcut = tmp_path / "shortcut"
    shortcut.symlink_to(tmp_path, target_is_directory=True)
    env["RAVENEYE_LIB_DIR"] = str(shortcut / "package")
    refused = _run("install.sh", env, "--dry-run")
    assert refused.returncode == 1 and unsafe in refused.stderr
    assert not Path(env["SUDO_LOG"]).exists() and not Path(env["HOME"]).exists()


def test_installed_preview_distinguishes_checkout_and_install(tmp_path):
    env = _env(tmp_path)
    root = Path(env["RAVENEYE_LIB_DIR"])
    (root / "installer").mkdir(parents=True)
    (root / "raveneye_pkg").mkdir()
    (root / "RavenEye.py").touch()
    (root / "raveneye_pkg/constants.py").touch()
    script = root / "installer/install.sh"
    shutil.copyfile(ROOT / "installer/install.sh", script)
    assert _run(script, env, "--dry-run").returncode == 1
    marker = root / ".raveneye-install"
    marker.write_text("RavenEye 6.6.6\n")
    assert _run(script, env, "--dry-run").returncode == 0
    assert marker.read_text() == "RavenEye 6.6.6\n"


@pytest.mark.parametrize("text", ["not RavenEye\n", "RavenEye 6.6.6\nkeep this folder\n"])
def test_unrecognized_marker_does_not_authorize_replacement(tmp_path, text):
    env = _env(tmp_path)
    root = Path(env["RAVENEYE_LIB_DIR"])
    root.mkdir(parents=True)
    marker = root / ".raveneye-install"
    marker.write_text(text)
    result = _run("install.sh", env, "--dry-run")
    assert result.returncode == 1 and marker.read_text() == text
    assert not Path(env["SUDO_LOG"]).exists()


def _previous_install(env):
    """Use a working previous command so its successful exit cannot mask an update error."""
    root = Path(env["RAVENEYE_LIB_DIR"])
    command = Path(env["RAVENEYE_BIN_DIR"])
    originals = {
        root / "_vendor/previous": b"old dependencies",
        root / ".playwright-browsers/previous": b"old browsers",
        root / ".raveneye-install": b"RavenEye 6.6.5\n",
        root / ".raveneye-files.json": b'{"README.md":"old digest"}\n',
        root / "RavenEye.py": b"old sources",
        root / "data/db.sqlite": b"private database",
        root / "reports/note.txt": b"private report",
        root / "raven_eye_config.json": b'{"language":"ru"}',
        root / "raveneye.log": b"private log",
        command / "raven": b"#!/bin/sh\nRAVENEYE_LAUNCHER=1\nexit 0\n",
        command / "raven.home": (str(root) + "\n").encode(),
    }
    for path, data in originals.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    (command / "raven").chmod(0o755)
    before_modes = {path: path.stat().st_mode for path in originals}
    return originals, before_modes


def _assert_restored(env, previous):
    originals, before_modes = previous
    root = Path(env["RAVENEYE_LIB_DIR"])
    command = Path(env["RAVENEYE_BIN_DIR"])
    for path, data in originals.items():
        assert path.is_file() and path.read_bytes() == data, path.name
        assert path.stat().st_mode == before_modes[path]
    assert set(root.glob(".raveneye-*")) == {root / ".raveneye-install", root / ".raveneye-files.json"}
    assert not list(command.glob(".raveneye-*"))
    assert not Path(env["SUDO_LOG"]).exists()


@pytest.mark.parametrize("suffix", ["", " — I see you", " — Eu vejo você", " — Te veo", " — Я тебя вижу"])
def test_installed_version_marker_follows_the_staged_version(tmp_path, suffix):
    env = _env(tmp_path)
    env["TEST_STAGED_BANNER"] = "RavenEye 7.0.0" + suffix
    env["TEST_ACTIVE_BANNER"] = "RavenEye 7.0.0 — I see you"
    result = _run("install.sh", env)
    assert result.returncode == 0, result.stderr
    marker = Path(env["RAVENEYE_LIB_DIR"]) / ".raveneye-install"
    assert marker.read_bytes() == b"RavenEye 7.0.0\n"
    assert marker.stat().st_mode & 0o777 == 0o600
    assert _run("uninstall.sh", env, "--dry-run").returncode == 0
    assert marker.is_file()


@pytest.mark.parametrize("stage", ["STAGED", "ACTIVE"])
@pytest.mark.parametrize("banner", ["", "PRIVATE", "RavenEye 7", "RavenEye 1.2.x",
                                    "RavenEye 7.0.0\nPRIVATE", "RavenEye 7.0.0/PRIVATE"])
def test_invalid_version_output_preserves_previous_install(tmp_path, stage, banner):
    env = _env(tmp_path)
    previous = _previous_install(env)
    env[f"TEST_{stage}_BANNER"] = banner
    result = _run("install.sh", env)
    assert result.returncode != 0
    assert "PRIVATE" not in result.stdout + result.stderr
    _assert_restored(env, previous)


def test_different_active_version_rolls_back_even_when_command_succeeds(tmp_path):
    env = _env(tmp_path)
    previous = _previous_install(env)
    env["TEST_STAGED_BANNER"] = "RavenEye 7.0.0 — Te veo"
    env["TEST_ACTIVE_BANNER"] = "RavenEye 6.6.5 — Я тебя вижу"
    result = _run("install.sh", env)
    assert result.returncode != 0
    _assert_restored(env, previous)


def test_first_install_help_defaults_to_english_without_python(tmp_path):
    env = _env(tmp_path)
    env.pop("RAVENEYE_LANG", None)
    env["PYTHON"] = "unavailable-interpreter"
    for script in ("install.sh", "uninstall.sh"):
        result = _run(script, env, "--help")
        assert result.returncode == 0 and "Usage" in result.stdout
    result = _run("install.sh", env)
    assert result.returncode == 1 and "Python not found" in result.stderr
    assert not Path(env["HOME"]).exists()
    assert not Path(env["SUDO_LOG"]).exists()


@pytest.mark.parametrize("language,missing,version,lock", [
    ("en", "Python not found", "requires Python 3.11", "Another RavenEye installation"),
    ("pt", "Python não encontrado", "requer Python 3.11", "Outra instalação RavenEye"),
    ("es", "No se encontró Python", "requiere Python 3.11", "Otra instalación de RavenEye"),
    ("ru", "Python не найден", "требуется Python 3.11", "Другая установка RavenEye"),
])
def test_install_failure_messages_follow_language(tmp_path, language, missing, version, lock):
    env = _env(tmp_path)
    env["RAVENEYE_LANG"] = language
    previous = _previous_install(env)
    for interpreter, expected in (("missing-python", missing), ("/bin/false", version)):
        result = _run("install.sh", dict(env, PYTHON=interpreter))
        assert result.returncode == 1 and expected in result.stderr
        if language != "pt":
            assert "Instale Python" not in result.stderr
        _assert_restored(env, previous)
    directory = Path(env["RAVENEYE_LIB_DIR"]) / ".raveneye-install.lock"
    directory.mkdir()
    result = _run("install.sh", env)
    assert result.returncode == 1 and lock in result.stderr
    assert str(directory) in result.stderr and directory.is_dir()
    directory.rmdir()
    _assert_restored(env, previous)


@pytest.mark.parametrize("language,warning", [
    ("en", "Unexpected symbolic link"), ("pt", "Link simbólico inesperado"),
    ("es", "Enlace simbólico inesperado"), ("ru", "Неожиданная символическая ссылка"),
])
def test_recovery_message_preserves_link_and_previous_files(tmp_path, language, warning):
    env = _env(tmp_path)
    env["RAVENEYE_LANG"] = language
    previous = _previous_install(env)
    outside = tmp_path / "unrelated"
    outside.mkdir()
    note = outside / "sample_report.pdf"
    note.write_bytes(b"keep")
    alias = Path(env["RAVENEYE_LIB_DIR"]) / "examples"
    alias.symlink_to(outside, target_is_directory=True)
    result = _run("install.sh", env)
    assert result.returncode == 1
    _assert_restored(env, previous)
    assert note.read_bytes() == b"keep" and alias.is_symlink()
    assert warning in result.stderr and str(alias) in result.stderr


@pytest.mark.parametrize("language,failure,success,removal", [
    ("en", "Could not install dependencies", "RavenEye installed", "To uninstall"),
    ("pt", "Não foi possível instalar as dependências", "RavenEye instalado", "Para desinstalar"),
    ("es", "No se pudieron instalar las dependencias", "RavenEye se instaló", "Para desinstalar"),
    ("ru", "Не удалось установить зависимости", "RavenEye установлен", "Удаление"),
])
def test_install_updates_keep_localized_notices_and_protect_data(tmp_path, language, failure, success, removal):
    env = _env(tmp_path)
    env["RAVENEYE_LANG"] = language
    previous = _previous_install(env)
    broken = tmp_path / "fail-local-stage"
    broken.write_text('#!/bin/sh\nif [ "$1" = "-m" ] && [ "$2" = pip ]; then exit 1; fi\n'
                      'exec "$PYTHON_STUB" "$@"\n')
    broken.chmod(0o755)
    result = _run("install.sh", dict(env, PYTHON_STUB=env["PYTHON"], PYTHON=str(broken)))
    assert result.returncode == 1 and failure in result.stderr
    _assert_restored(env, previous)
    result = _run("install.sh", env)
    assert result.returncode == 0, result.stderr
    assert success in result.stdout and removal in result.stdout
    if language != "pt":
        for fragment in ("não detectado", "Instalado.", "instalado em modo", "Sem argumentos",
                         "Bibliotecas nativas", "em novos terminais", "Renderização headless"):
            assert fragment not in result.stdout + result.stderr
    root = Path(env["RAVENEYE_LIB_DIR"])
    for name in ("raven_eye_config.json", "raveneye.log", "data/db.sqlite", "reports/note.txt"):
        assert (root / name).read_bytes() == previous[0][root / name]


@pytest.mark.parametrize("cut", [
    "vendor-backup", "vendor-replacement", "browser-backup", "browser-replacement",
    "marker", "launcher", "inventory",
])
def test_interrupt_after_rename_restores_previous_install(tmp_path, cut):
    """Send TERM immediately after a real rename, before the shell records it."""
    env = _env(tmp_path)
    previous = _previous_install(env)
    mv = tmp_path / "fake-bin/mv"
    mv.write_text("""#!/bin/sh
"$REAL_MV" "$@" || exit 1
[ "$1" != -f ] || shift
[ ! -e "$SENT" ] || exit 0
case "$CUT:$2" in
  vendor-backup:*/.raveneye-vendor-backup.*|vendor-replacement:*/_vendor|\
  browser-backup:*/.raveneye-browsers-backup.*|browser-replacement:*/.playwright-browsers|\
  marker:*/.raveneye-install|launcher:*/raven.home|inventory:*/.raveneye-files.json)
    printf 'interrupted' > "$SENT"
    kill -TERM "$PPID" ;;
esac
""")
    mv.chmod(0o755)
    sent = tmp_path / "signal-sent"
    env.update(REAL_MV=shutil.which("mv"), CUT=cut, SENT=str(sent))
    result = _run("install.sh", env)
    assert sent.is_file() and result.returncode == 143, result.stderr
    _assert_restored(env, previous)


@pytest.mark.parametrize("filename", [
    "_vendor", ".playwright-browsers", ".raveneye-install", "raven.home", "raven", ".raveneye-files.json",
])
def test_failed_publish_preserves_all_original_files(tmp_path, filename):
    env = _env(tmp_path)
    root = Path(env["RAVENEYE_LIB_DIR"])
    command = Path(env["RAVENEYE_BIN_DIR"])
    previous = _previous_install(env)
    mv = tmp_path / "fake-bin/mv"
    mv.write_text("""#!/bin/sh
for last do :; done
if [ "$last" = "$FAILED_PATH" ] && [ ! -e "$SENT" ]; then
  printf 'failed' > "$SENT"
  exit 42
fi
exec "$REAL_MV" "$@"
""")
    mv.chmod(0o755)
    sent = tmp_path / "refused-rename"
    path = (command if filename in ("raven", "raven.home") else root) / filename
    env.update(REAL_MV=shutil.which("mv"), FAILED_PATH=str(path), SENT=str(sent))
    result = _run("install.sh", env)
    assert sent.is_file() and result.returncode != 0, result.stderr
    _assert_restored(env, previous)


def test_interrupted_first_install_leaves_no_metadata_or_command(tmp_path):
    env = _env(tmp_path)
    mv = tmp_path / "fake-bin/mv"
    mv.write_text("""#!/bin/sh
"$REAL_MV" "$@" || exit 1
for last do :; done
case "$last" in */.raveneye-files.json) kill -TERM "$PPID" ;; esac
""")
    mv.chmod(0o755)
    env.update(REAL_MV=shutil.which("mv"))
    result = _run("install.sh", env)
    assert result.returncode == 143, result.stderr
    for key in ("RAVENEYE_LIB_DIR", "RAVENEYE_BIN_DIR"):
        assert not list(Path(env[key]).iterdir())
    assert not Path(env["SUDO_LOG"]).exists()
