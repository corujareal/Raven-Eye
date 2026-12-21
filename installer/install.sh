#!/usr/bin/env sh
# RavenEye — instalador único. Uma execução faz tudo:
#   1) instala o pacote COMPLETO e tenta preparar Chromium headless,
#      nativo da distro quando disponível ou fornecido pelo Playwright;
#   2) cria o comando 'raven';
#   3) tenta copiar o launcher global para /usr/local/bin/raven.
#      O teste de versão não valida privilégios. Termux instala o runtime estático;
#      Termux mantém o runtime sem headless, que não é suportado pelo Playwright.
#
# Todas as dependências ficam embutidas neste script: não há
# requirements*.txt separado para manter em sincronia.
set -eu
umask 077

# ==================================================================
# DEPENDÊNCIAS EMBUTIDAS
# ==================================================================
# BASE: runtime obrigatorio em todas as instalacoes suportadas.
CORE_DEPS='
beautifulsoup4>=4.12,<5
colorama>=0.4.6,<1
aiohttp>=3.10,<4
httpx>=0.27,<1
rich>=13.7,<15
click>=8.1,<9
python-dotenv>=1.0,<2
dnspython>=2.6,<3
python-whois>=0.9,<1
tqdm>=4.66,<5
requests[socks]>=2.33.0,<3
PySocks>=1.7,<2
shodan>=1.31,<2
'

# FULL: recursos (parsing XML rápido,
# validação de config, ORM do banco, geração de PDF).
FULL_DEPS='
lxml>=5.2,<7
PyYAML>=6.0,<7
pydantic>=2.7,<3
pydantic-settings>=2.2,<3
reportlab>=4.0,<5
Pillow>=13.0.0,<14
'

# PROTOCOLS: adaptadores de protocolo, navegadores Playwright e loop
# de eventos de performance.
PROTOCOL_DEPS="
uvloop>=0.19,<1; sys_platform == 'linux'
playwright>=1.48,<2
asyncssh>=2.14,<3
aioftp>=0.23,<1
aiosmtplib>=5.1.2,<6
motor>=3.5,<4
asyncpg>=0.29,<1
aiomysql>=0.2,<1
smbprotocol>=1.14,<2
"

# TEST: tooling de desenvolvimento/teste instalado junto com o pacote.
TEST_DEPS='
pytest>=8,<9
pytest-asyncio>=0.23,<2
coverage>=7,<8
testcontainers>=4,<5
'

# Literal strings only. Help and preview must work without Python.
notice() {
  case "${RAVENEYE_LANG:-en}" in
    en) printf '%s\n' "$2" ;;
    es) printf '%s\n' "$3" ;;
    ru) printf '%s\n' "$4" ;;
    *)  printf '%s\n' "$1" ;;
  esac
}

usage() {
  notice 'Uso' 'Usage' 'Uso' 'Использование'
  printf '  sh installer/install.sh [--dry-run] [-h]\n\n'
  notice 'Instala o pacote completo para o usuário. A cópia do comando global pode pedir autorização.' \
    'Install the complete package for this user. Copying the system command may require approval.' \
    'Instala el paquete completo para este usuario. Copiar el comando global puede requerir autorización.' \
    'Установка полного пакета для текущего пользователя. Копирование системной команды может потребовать разрешения.'
  notice 'O navegador é opcional. O Termux usa o runtime estático.' \
    'The browser is optional. Termux uses the static runtime.' \
    'El navegador es opcional. Termux usa el entorno estático.' \
    'Браузер необязателен. В Termux используется статический режим.'
  printf '\n'
  notice 'Opções' 'Options' 'Opciones' 'Параметры'
  printf '  --dry-run   '
  notice 'Mostra o plano sem alterar arquivos, instalar pacotes ou chamar sudo.' \
    'Preview changes without modifying files, installing packages or calling sudo.' \
    'Muestra el plan sin modificar archivos, instalar paquetes ni ejecutar sudo.' \
    'Показать план без изменения файлов, установки пакетов или вызова sudo.'
  printf '  -h, --help  '
  notice 'Mostra esta ajuda.' 'Show this help.' 'Muestra esta ayuda.' 'Показать эту справку.'
  printf '\n'
  notice 'Variáveis de ambiente' 'Environment variables' 'Variables de entorno' 'Переменные окружения'
  printf '  RAVENEYE_BIN_DIR, RAVENEYE_LIB_DIR, RAVENEYE_SYSTEM_BIN_DIR\n'
  printf '  PYTHON      '
  notice 'Interpretador (padrão python3).' 'Interpreter (default python3).' \
    'Intérprete (python3 por defecto).' 'Интерпретатор (по умолчанию python3).'
  printf '  RAVENEYE_LANG  (pt, en, es, ru)\n\n'
  printf '  raven --help\n  sh installer/uninstall.sh\n'
}

DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    -h|--help) usage; exit 0 ;;
    --dry-run) DRY_RUN=1 ;;
    *) notice 'Opção desconhecida' 'Unknown option' 'Opción desconocida' 'Неизвестный параметр' >&2; usage >&2; exit 2 ;;
  esac
done

SCRIPT_PATH=$0
case "$SCRIPT_PATH" in -*) SCRIPT_PATH=./$SCRIPT_PATH ;; esac
SCRIPT_DIR=$(CDPATH= cd -P "$(dirname "$SCRIPT_PATH")" 2>/dev/null && pwd -P) || {
  notice "Não foi possível localizar a pasta do instalador." \
    "Could not locate the installer directory." \
    "No se pudo localizar el directorio del instalador." \
    "Не удалось найти каталог установщика." >&2
  exit 1
}
ROOT=$(CDPATH= cd -P "$SCRIPT_DIR/.." 2>/dev/null && pwd -P) || {
  notice "Não foi possível localizar a raiz do RavenEye." \
    "Could not locate the RavenEye root directory." \
    "No se pudo localizar el directorio raíz de RavenEye." \
    "Не удалось найти корневой каталог RavenEye." >&2
  exit 1
}

# Monta um arquivo de requirements temporário a partir das listas embutidas
# acima (CORE+FULL+PROTOCOLS+TEST — sempre o pacote completo). pip -r
# continua sendo o mecanismo real de instalação; só a origem do texto mudou.
build_requirements_file() {
  out=$(mktemp "${TMPDIR:-/tmp}/raveneye-deps.XXXXXX")
  printf '%s\n' "$CORE_DEPS" >>"$out"
  printf '%s\n' "$FULL_DEPS" >>"$out"
  if is_termux_env; then
    # uvloop is Linux-only and cannot be built for Android's Bionic libc.
    printf '%s\n' "$PROTOCOL_DEPS" | sed '/^uvloop[><=~]/d' >>"$out"
  else
    printf '%s\n' "$PROTOCOL_DEPS" >>"$out"
  fi
  printf '%s\n' "$TEST_DEPS" >>"$out"
  printf '%s' "$out"
}

is_termux_env() {
  case "${PREFIX:-}" in *com.termux*) return 0 ;; *) return 1 ;; esac
}

is_debian_apt_env() {
  [ "$(uname -s 2>/dev/null || true)" = "Linux" ] || return 1
  # Arch derivatives (including Archcraft) can carry compatibility metadata
  # or helper tools that resemble Debian. Never let Playwright call apt-get
  # when the package manager selected for this host is pacman.
  [ "$PACKAGE_MANAGER" != "pacman" ] || return 1
  case " ${DISTRO_ID:-} ${DISTRO_LIKE:-} " in
    *" arch "*) return 1 ;;
    *" debian "*|*" ubuntu "*)
      [ "$PACKAGE_MANAGER" = "apt-get" ] || [ "$PACKAGE_MANAGER" = "apt" ]
      ;;
    *) return 1 ;;
  esac
}

read_os_release_field() {
  field=$1
  release_file=${RAVENEYE_OS_RELEASE_FILE:-/etc/os-release}
  [ -r "$release_file" ] || release_file=/usr/lib/os-release
  [ -r "$release_file" ] || return 0
  value=$(sed -n "s/^${field}=//p" "$release_file" | head -n 1)
  value=${value#\"}; value=${value%\"}
  value=${value#\'}; value=${value%\'}
  printf '%s' "$value"
}

manager_available() {
  command -v "$1" >/dev/null 2>&1
}

detect_package_manager() {
  if is_termux_env && manager_available pkg; then printf 'pkg (Termux)'; return; fi

  # Prefer the manager implied by os-release. PATH order alone is unreliable
  # on derivative distros that may also ship compatibility tools.
  distro_family="${DISTRO_ID:-} ${DISTRO_LIKE:-}"
  case "$distro_family" in
    *arch*)
      if manager_available pacman; then printf 'pacman'; else printf 'não detectado'; fi
      return
      ;;
    *debian*|*ubuntu*)
      if manager_available apt-get; then printf 'apt-get'; return; fi
      if manager_available apt; then printf 'apt'; return; fi
      printf 'não detectado'; return
      ;;
    *fedora*|*rhel*|*centos*|*rocky*|*alma*)
      if manager_available dnf; then printf 'dnf'; return; fi
      if manager_available yum; then printf 'yum'; return; fi
      printf 'não detectado'; return
      ;;
    *suse*) if manager_available zypper; then printf 'zypper'; else printf 'não detectado'; fi; return ;;
    *alpine*) if manager_available apk; then printf 'apk'; else printf 'não detectado'; fi; return ;;
    *void*) if manager_available xbps-install; then printf 'xbps-install'; else printf 'não detectado'; fi; return ;;
    *gentoo*) if manager_available emerge; then printf 'emerge'; else printf 'não detectado'; fi; return ;;
    *solus*) if manager_available eopkg; then printf 'eopkg'; else printf 'não detectado'; fi; return ;;
    *clearlinux*) if manager_available swupd; then printf 'swupd'; else printf 'não detectado'; fi; return ;;
  esac

  case "$(uname -s 2>/dev/null || true)" in
    Darwin) if manager_available brew; then printf 'brew'; return; fi ;;
    FreeBSD) if manager_available pkg; then printf 'pkg (FreeBSD)'; return; fi ;;
    OpenBSD) if manager_available pkg_add; then printf 'pkg_add'; return; fi ;;
    NetBSD) if manager_available pkgin; then printf 'pkgin'; return; fi ;;
  esac

  for candidate in apt-get dnf yum pacman zypper apk xbps-install emerge eopkg swupd brew pkg pkgin pkg_add; do
    if manager_available "$candidate"; then printf '%s' "$candidate"; return; fi
  done
  printf 'não detectado'
}

detect_environment() {
  if is_termux_env; then
    DISTRO=Termux
  else
    DISTRO=$(read_os_release_field PRETTY_NAME)
    if [ -z "$DISTRO" ]; then
      DISTRO=$(uname -s 2>/dev/null || printf 'Unix')
    fi
  fi
  DISTRO_ID=$(read_os_release_field ID)
  DISTRO_LIKE=$(read_os_release_field ID_LIKE)
  PACKAGE_MANAGER=$(detect_package_manager)
  if [ "$(id -u)" -eq 0 ]; then
    PRIVILEGE_MODE=root
  else
    PRIVILEGE_MODE=$(notice 'sem-root' 'regular user' 'usuario normal' 'обычный пользователь')
  fi
  printf '%s: %s' "$(notice 'Ambiente' 'Environment' 'Entorno' 'Среда')" "$DISTRO"
  [ -z "$DISTRO_ID" ] || printf ' (ID=%s)' "$DISTRO_ID"
  printf '\n%s: %s\n' "$(notice 'Privilégio' 'Privileges' 'Privilegios' 'Права')" "$PRIVILEGE_MODE"
  display_manager=$PACKAGE_MANAGER
  if [ "$display_manager" = 'não detectado' ]; then
    display_manager=$(notice 'não detectado' 'not detected' 'no detectado' 'не определён')
  fi
  printf '%s: %s\n' "$(notice 'Gerenciador detectado' 'Package manager' 'Gestor de paquetes' 'Менеджер пакетов')" "$display_manager"
  if command -v "${PYTHON:-python3}" >/dev/null 2>&1; then
    printf 'Python: %s\n' "$(command -v "${PYTHON:-python3}")"
  else
    notice 'Python: não encontrado' 'Python: not found' 'Python: no encontrado' 'Python: не найден'
  fi
}

# Keep example commands as data. Only translate the surrounding message.
python_hint() {
  notice 'Instale Python e pip pelo gerenciador de pacotes do sistema. Exemplo' \
    'Install Python and pip with the system package manager. Example' \
    'Instala Python y pip con el gestor de paquetes del sistema. Ejemplo' \
    'Установите Python и pip через системный менеджер пакетов. Пример'
  printf '  %s\n' "$1"
}

python_manager_hint() {
  notice "Instale Python e pip pelo gerenciador $display_manager." \
    "Install Python and pip with $display_manager." \
    "Instala Python y pip con $display_manager." \
    "Установите Python и pip через $display_manager."
}

dependency_help() {
  case "$PACKAGE_MANAGER" in
    'pkg (Termux)') python_hint 'pkg install python' ;;
    apt-get) python_hint 'sudo apt-get install python3 python3-pip' ;;
    dnf) python_hint 'sudo dnf install python3 python3-pip' ;;
    yum) python_hint 'sudo yum install python3 python3-pip' ;;
    pacman) python_hint 'sudo pacman -S python python-pip' ;;
    zypper) python_hint 'sudo zypper install python3 python3-pip' ;;
    apk) python_hint 'doas apk add python3 py3-pip' ;;
    xbps-install) python_hint 'sudo xbps-install -S python3 python3-pip' ;;
    emerge) python_manager_hint ;;
    eopkg) python_manager_hint ;;
    swupd) python_manager_hint ;;
    brew) python_hint 'brew install python' ;;
    'pkg (FreeBSD)') python_hint 'sudo pkg install python3 py311-pip' ;;
    pkg_add) python_manager_hint ;;
    pkgin) python_manager_hint ;;
    pkg) python_manager_hint ;;
    *) notice 'Instale Python 3.11+ e pip pelo gerenciador de pacotes desta plataforma e tente novamente.' \
         'Install Python 3.11 or later and pip with the system package manager, then try again.' \
         'Instala Python 3.11 o posterior y pip con el gestor de paquetes del sistema y vuelve a intentarlo.' \
         'Установите Python 3.11 или новее и pip через системный менеджер пакетов и повторите попытку.' ;;
  esac
}

run_with_privilege() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  elif command -v doas >/dev/null 2>&1; then
    doas "$@"
  else
    notice "Instalar bibliotecas do Chromium exige root, sudo ou doas." \
      "Installing the Chromium libraries requires root, sudo or doas." \
      "La instalación de las bibliotecas de Chromium requiere root, sudo o doas." \
      "Для установки библиотек Chromium требуется root, sudo или doas." >&2
    return 1
  fi
}

install_termux_build_dependencies() {
  [ "$IS_TERMUX" = "1" ] || return 0
  if ! command -v pkg >/dev/null 2>&1; then
    notice "Termux detectado, mas o comando pkg não está disponível." \
      "Termux detected, but the pkg command is unavailable." \
      "Se detectó Termux, pero el comando pkg no está disponible." \
      "Обнаружен Termux, но команда pkg недоступна." >&2
    return 1
  fi
  # Termux has no manylinux wheels for several native Python packages in the
  # runtime. Install its supported toolchain and library headers for pip builds.
  pkg install -y clang make pkg-config rust openssl libffi libxml2 libxslt \
    libjpeg-turbo libpng freetype libwebp littlecms
}

install_arch_browser_dependencies() {
  # Never call Playwright --with-deps on Arch: it assumes an apt-based host.
  run_with_privilege pacman -S --needed chromium
}

system_chromium_available() {
  if [ -n "${RAVENEYE_CHROMIUM_EXECUTABLE:-}" ] && [ -x "$RAVENEYE_CHROMIUM_EXECUTABLE" ]; then
    return 0
  fi
  for browser_name in chromium chromium-browser google-chrome-stable google-chrome chrome; do
    command -v "$browser_name" >/dev/null 2>&1 && return 0
  done
  return 1
}

install_browser_system_dependencies() {
  [ "$(uname -s 2>/dev/null || true)" = "Linux" ] || return 0
  if system_chromium_available; then
    notice "Chromium nativo encontrado; não será necessário instalar pacotes de navegador no sistema." \
      "System Chromium found. No additional system browser packages are needed." \
      "Se encontró Chromium en el sistema. No se necesitan más paquetes del navegador." \
      "В системе найден Chromium. Дополнительные пакеты браузера не нужны."
    return 0
  fi
  case "$PACKAGE_MANAGER" in
    pacman) install_arch_browser_dependencies ;;
    dnf|yum)
      run_with_privilege "$PACKAGE_MANAGER" install chromium
      ;;
    zypper)
      run_with_privilege zypper install chromium
      ;;
    apk)
      # Chromium comes from musl-native Alpine packages; gcompat is a
      # best-effort bridge for the Playwright Node driver. The local smoke
      # test decides whether this combination actually works on this release.
      run_with_privilege apk add chromium gcompat
      ;;
    xbps-install)
      run_with_privilege xbps-install -S chromium
      ;;
    emerge)
      run_with_privilege emerge --ask --oneshot www-client/chromium
      ;;
    eopkg)
      run_with_privilege eopkg install chromium
      ;;
    apt-get|apt)
      # The supported Debian/Ubuntu path is handled by Playwright --with-deps.
      return 0
      ;;
    brew)
      # macOS supplies native browser libraries; Playwright installs its binary.
      return 0
      ;;
    *)
      notice "Bibliotecas nativas não instaladas automaticamente para '$display_manager'; verificando Chromium instalado." \
        "Native libraries were not installed automatically ($display_manager). Checking the installed Chromium." \
        "Las bibliotecas nativas no se instalaron automáticamente ($display_manager). Comprobando Chromium." \
        "Системные библиотеки не установлены автоматически ($display_manager). Проверяем установленный Chromium." >&2
      return 0
      ;;
  esac
}

install_playwright_chromium() {
  PYTHONPATH="$VENDOR_STAGE${PYTHONPATH:+:$PYTHONPATH}" \
    PLAYWRIGHT_BROWSERS_PATH="$BROWSER_STAGE" \
    "$PYTHON" -m playwright install chromium
}

install_playwright_chromium_with_deps() {
  if [ "$(id -u)" -eq 0 ]; then
    PYTHONPATH="$VENDOR_STAGE${PYTHONPATH:+:$PYTHONPATH}" \
      PLAYWRIGHT_BROWSERS_PATH="$BROWSER_STAGE" \
      "$PYTHON" -m playwright install --with-deps chromium
  elif command -v sudo >/dev/null 2>&1; then
    sudo env "PYTHONPATH=$VENDOR_STAGE${PYTHONPATH:+:$PYTHONPATH}" \
      "PLAYWRIGHT_BROWSERS_PATH=$BROWSER_STAGE" "$PYTHON" \
      -m playwright install --with-deps chromium
  elif command -v doas >/dev/null 2>&1; then
    doas env "PYTHONPATH=$VENDOR_STAGE${PYTHONPATH:+:$PYTHONPATH}" \
      "PLAYWRIGHT_BROWSERS_PATH=$BROWSER_STAGE" "$PYTHON" \
      -m playwright install --with-deps chromium
  else
    install_playwright_chromium
  fi
}

run_chromium_smoke_test() {
  smoke_source=$1
  smoke_vendor=$2
  smoke_browsers=$3
  PYTHONPATH="$smoke_source:$smoke_vendor${PYTHONPATH:+:$PYTHONPATH}" \
    PLAYWRIGHT_BROWSERS_PATH="$smoke_browsers" \
    "$PYTHON" -c 'import os, sys
from raveneye.core.browser import chromium_runtime_smoke
from raveneye_pkg.doctor import browser_diagnostic
ok, detail = chromium_runtime_smoke()
message = browser_diagnostic(ok, detail, os.environ.get("RAVENEYE_LANG") or "en")
print(message, file=sys.stderr if not ok else sys.stdout)
raise SystemExit(0 if ok else 1)'
}

has_entries() {
  directory=$1
  for entry in "$directory"/* "$directory"/.[!.]* "$directory"/..?*; do
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    return 0
  done
  return 1
}

# Keep only the version line understood by the uninstaller. The localized
# slogan may differ between the staged source and the user's saved profile.
version_marker() {
  banner=$(COLUMNS=120 "$@" --version 2>/dev/null) || return 1
  case "$banner" in
    *'
'*) return 1 ;;
  esac
  marker_line=${banner%%" — "*}
  printf '%s\n' "$marker_line" | LC_ALL=C grep -E '^RavenEye [0-9]+[.][0-9]+[.][0-9]+$'
}

single_regular_file() {
  [ ! -L "$1" ] && [ -f "$1" ] &&
    [ "$(find "$1" -prune -links 1 -print 2>/dev/null)" = "$1" ]
}

launcher_is_raveneye() {
  single_regular_file "$1" && grep -Fx 'RAVENEYE_LAUNCHER=1' "$1" >/dev/null 2>&1
}

# The optional Linux adapter in 84bbecb predates this launcher. Recognizing
# it only changes the notice. It must never authorize replacement or execution.
legacy_system_adapter() {
  [ ! -L "$1" ] && [ -f "$1" ] && command -v sha256sum >/dev/null 2>&1 || return 1
  [ "$(find "$1" -prune -type f -links 1 -size 1221c -print 2>/dev/null)" = "$1" ] || return 1
  adapter_sum=$(sha256sum 2>/dev/null < "$1") || return 1
  [ "${adapter_sum%% *}" = cbe2af277316a14342a57d8a78e5908aa9ead1c3ae8fa7f55af92b6d3f13c41e ]
}

# Preview and installation must agree on which existing files to preserve.
# Never run a foreign command to identify it.
check_system_command() {
  if [ -L "$SYSTEM_BIN_DIR" ] || [ -L "$SYSTEM_BIN_DIR/raven" ] ||
     { [ -d "$SYSTEM_BIN_DIR" ] && [ ! -x "$SYSTEM_BIN_DIR" ]; } ||
     { [ -e "$SYSTEM_BIN_DIR/raven" ] && ! launcher_is_raveneye "$SYSTEM_BIN_DIR/raven"; }; then
    if [ ! -L "$SYSTEM_BIN_DIR" ] && legacy_system_adapter "$SYSTEM_BIN_DIR/raven"; then
      notice 'O comando global existente será preservado. O adaptador antigo raven-system executa toda a aplicação como o usuário de origem, mesmo com sudo. Ele depende do lançador pessoal.' \
        'The existing system command will be kept. The old raven-system adapter runs the entire application as the original user, even with sudo. It requires the personal launcher.' \
        'Se conservará el comando global existente. El adaptador antiguo raven-system ejecuta toda la aplicación con la cuenta de origen, incluso con sudo. Necesita el lanzador personal.' \
        'Существующая системная команда будет сохранена. Старый адаптер raven-system запускает всё приложение от имени исходного пользователя даже при вызове через sudo. Ему нужен пользовательский файл запуска.'
      return 1
    fi
    notice 'O comando global existente será preservado. Não foi possível identificá-lo como lançador do RavenEye.' \
      'The existing system command will be kept. It could not be identified as a RavenEye launcher.' \
      'Se conservará el comando global existente. No se pudo identificar como lanzador de RavenEye.' \
      'Существующая системная команда будет сохранена. Не удалось подтвердить, что она запускает RavenEye.'
    return 1
  fi
  if [ -e "$SYSTEM_BIN_DIR/raven.home" ] || [ -L "$SYSTEM_BIN_DIR/raven.home" ]; then
    if [ ! -f "$SYSTEM_BIN_DIR/raven" ] || ! single_regular_file "$SYSTEM_BIN_DIR/raven.home" ||
       [ "$(sed -n '$=' "$SYSTEM_BIN_DIR/raven.home" 2>/dev/null)" != 1 ] ||
       ! grep -Fx "$LIB_DIR" "$SYSTEM_BIN_DIR/raven.home" >/dev/null 2>&1; then
      notice 'Os arquivos globais serão preservados. Não foi possível associar raven.home a esta instalação.' \
        'The system command files will be kept. The raven.home file could not be matched to this installation.' \
        'Se conservarán los archivos del comando global. No se pudo asociar raven.home a esta instalación.' \
        'Файлы системной команды будут сохранены. Не удалось связать raven.home с этой установкой.'
      return 1
    fi
  fi
  return 0
}

# Match the uninstaller's path checks before packaging or creating directories.
validate_directory() {
  directory_label=$1
  component=$2
  case "$component" in
    /|"$HOME"|"${PREFIX:-/non-termux}")
      printf '%s: ' "$directory_label" >&2
      notice 'Diretório protegido.' 'Protected directory.' 'Directorio protegido.' 'Защищённый каталог.' >&2
      return 1 ;;
    *//*|*/../*|*/..|*/./*|*/.|*/|*'
'*) ;;
    /*)
      while [ -n "$component" ] && [ "$component" != / ]; do
        if [ -L "$component" ]; then
          printf '%s: ' "$directory_label" >&2
          notice 'O caminho contém um link simbólico.' 'The path contains a symbolic link.' \
            'La ruta contiene un enlace simbólico.' 'В пути есть символическая ссылка.' >&2
          return 1
        fi
        if [ -e "$component" ] && [ ! -d "$component" ]; then
          printf '%s: ' "$directory_label" >&2
          notice 'O caminho contém um arquivo onde deveria haver uma pasta.' 'A path component is not a directory.' \
            'Un componente de la ruta no es un directorio.' 'Один из компонентов пути не является каталогом.' >&2
          return 1
        fi
        component=${component%/*}
      done
      return 0 ;;
  esac
  printf '%s: ' "$directory_label" >&2
  notice 'Use um caminho absoluto, sem pontos isolados, quebras de linha ou barras duplicadas ou finais.' \
    'Use an absolute path without dot segments, newlines, repeated slashes or a trailing slash.' \
    'Usa una ruta absoluta sin segmentos de punto, saltos de línea ni barras repetidas o finales.' \
    'Укажите абсолютный путь без сегментов с точками, переводов строки, двойных или завершающих косых черт.' >&2
  return 1
}

validate_install_paths() {
  validate_directory RAVENEYE_BIN_DIR "$BIN_DIR" || return 1
  validate_directory RAVENEYE_LIB_DIR "$LIB_DIR" || return 1
  validate_directory RAVENEYE_SYSTEM_BIN_DIR "$SYSTEM_BIN_DIR" || return 1
  if [ -e "$LIB_DIR/.git" ] || [ -L "$LIB_DIR/.git" ] ||
     { [ "$LIB_DIR" = "$ROOT" ] && [ ! -f "$LIB_DIR/.raveneye-install" ]; }; then
    notice 'A pasta de código-fonte será preservada. Escolha outro destino.' \
      'Source checkout preserved. Choose a different destination.' \
      'Se conserva el código fuente. Elige otro destino.' \
      'Исходный код сохранён. Выберите другой каталог.' >&2
    return 1
  fi
  if [ "$SYSTEM_BIN_DIR" = "$BIN_DIR" ] || [ "$LIB_DIR" = "$SYSTEM_BIN_DIR" ]; then
    notice 'Escolha diretórios diferentes para a instalação e os comandos.' \
      'Use separate directories for the installation and commands.' \
      'Usa directorios distintos para la instalación y los comandos.' \
      'Для установки и команд нужны отдельные каталоги.' >&2
    return 1
  fi
  case "$BIN_DIR/" in "$LIB_DIR/"*) overlap=1 ;; *) overlap=0 ;; esac
  case "$LIB_DIR/" in "$BIN_DIR/"*) overlap=1 ;; esac
  if [ "$overlap" = 1 ]; then
    notice 'Os diretórios do comando e do pacote não podem se sobrepor.' \
      'The command and package directories must not overlap.' \
      'Los directorios del comando y del paquete no deben solaparse.' \
      'Каталоги команды и пакета не должны быть вложены друг в друга.' >&2
    return 1
  fi
  for file in "$LIB_DIR/.raveneye-install" "$LIB_DIR/.raveneye-files.json" "$BIN_DIR/raven" "$BIN_DIR/raven.home"; do
    if [ -L "$file" ] || { [ -e "$file" ] && ! single_regular_file "$file"; }; then
      printf '%s: ' "${file##*/}" >&2
      notice 'Esperava um arquivo regular sem outros vínculos. Destino preservado.' \
        'Expected a regular file with one link. Destination preserved.' \
        'Se esperaba un archivo normal con un solo enlace. Se conserva el destino.' \
        'Ожидался обычный файл с одной ссылкой. Содержимое сохранено.' >&2
      return 1
    fi
  done
  if { [ -e "$BIN_DIR/raven" ] || [ -e "$BIN_DIR/raven.home" ]; } && ! launcher_is_raveneye "$BIN_DIR/raven"; then
    notice 'Os arquivos existentes não pertencem a um comando RavenEye reconhecido. Nada foi substituído.' \
      'Existing command files do not match a RavenEye installation. No files were replaced.' \
      'Los archivos existentes no corresponden a RavenEye. No se sustituyó ningún archivo.' \
      'Файлы команды не относятся к известной установке RavenEye. Файлы не заменены.' >&2
    return 1
  fi
  if [ -d "$LIB_DIR" ] && has_entries "$LIB_DIR"; then
    marker_ok=0
    # Older installs can have a named release or no marker at all.
    if [ -f "$LIB_DIR/.raveneye-install" ]; then
      if [ "$(sed -n '$=' "$LIB_DIR/.raveneye-install")" = 1 ] &&
         grep -Eq '^RavenEye [[:alnum:]][[:alnum:].+_-]*$' "$LIB_DIR/.raveneye-install"; then marker_ok=1; fi
    elif [ -f "$LIB_DIR/RavenEye.py" ] && [ -f "$LIB_DIR/raveneye_pkg/constants.py" ]; then
      marker_ok=1
    fi
    partial_empty_vendor=0
    if [ -d "$LIB_DIR/_vendor" ] && [ ! -L "$LIB_DIR/_vendor" ] && ! has_entries "$LIB_DIR/_vendor"; then
      partial_empty_vendor=1
      for existing_entry in "$LIB_DIR"/* "$LIB_DIR"/.[!.]* "$LIB_DIR"/..?*; do
        [ -e "$existing_entry" ] || [ -L "$existing_entry" ] || continue
        [ "$existing_entry" = "$LIB_DIR/_vendor" ] || { partial_empty_vendor=0; break; }
      done
    fi
    if [ "$marker_ok" != 1 ] && [ "$partial_empty_vendor" != 1 ]; then
      notice 'Dados desconhecidos no destino. Arquivos preservados.' 'Unrecognized destination contents. Files preserved.' \
        'Contenido desconocido en el destino. Se conservan los archivos.' 'В каталоге есть неизвестные данные. Файлы сохранены.' >&2
      return 1
    fi
  fi
  return 0
}

if [ -z "${HOME:-}" ]; then
  notice 'HOME não está definido.' 'HOME is unset.' 'HOME no está definido.' 'Переменная HOME не задана.' >&2
  exit 1
fi
BIN_DIR="${RAVENEYE_BIN_DIR:-$HOME/.local/bin}"
LIB_DIR="${RAVENEYE_LIB_DIR:-$HOME/.local/share/raveneye}"
SYSTEM_BIN_DIR="${RAVENEYE_SYSTEM_BIN_DIR:-/usr/local/bin}"
IS_TERMUX=0
if is_termux_env; then
  IS_TERMUX=1
  BIN_DIR="${RAVENEYE_BIN_DIR:-$PREFIX/bin}"
  LIB_DIR="${RAVENEYE_LIB_DIR:-$PREFIX/share/raveneye}"
fi
PYTHON=${PYTHON:-python3}
detect_environment
validate_install_paths || exit 1

if [ "$DRY_RUN" = "1" ]; then
  notice 'Modo dry-run. Nenhuma ação foi executada.' 'Dry run. No changes were made.' \
    'Simulación. No se realizó ningún cambio.' 'Предварительная проверка. Файлы не изменены.'
  printf '%s: %s\n' "$(notice 'Destino do comando' 'Command path' 'Ruta del comando' 'Путь к команде')" "$BIN_DIR/raven"
  printf '%s: %s\n' "$(notice 'Código e dependências' 'Code and dependencies' 'Código y dependencias' 'Код и зависимости')" "$LIB_DIR"
  notice 'O instalador prepara as dependências em uma pasta temporária, verifica os arquivos e testa a versão.' \
    'The installer stages dependencies in a temporary directory, checks the files and tests the version.' \
    'El instalador prepara las dependencias en un directorio temporal, comprueba los archivos y verifica la versión.' \
    'Установщик готовит зависимости во временном каталоге, проверяет файлы и версию.'
  if [ "$IS_TERMUX" = "1" ]; then
    notice 'O Termux usa o runtime estático e o comando local. As dependências podem exigir compilação.' \
      'Termux uses the static runtime and local command. Dependencies may require compilation.' \
      'Termux usa el entorno estático y el comando local. Algunas dependencias pueden requerir compilación.' \
      'Termux использует статический режим и локальную команду. Зависимостям может потребоваться компиляция.'
  else
    notice 'O navegador opcional pode exigir pacotes do sistema ou o download do Chromium.' \
      'The optional browser may require system packages or a Chromium download.' \
      'El navegador opcional puede requerir paquetes del sistema o la descarga de Chromium.' \
      'Для дополнительного браузера могут понадобиться системные пакеты или загрузка Chromium.'
    if ! check_system_command; then
      exit 0
    elif command -v sudo >/dev/null 2>&1; then
      printf '%s: %s\n' "$(notice 'Comando global sujeito a autorização' 'System command subject to approval' \
        'Comando global sujeto a autorización' 'Системная команда может потребовать разрешения')" "$SYSTEM_BIN_DIR/raven"
    else
      notice 'Comando global ignorado por falta de sudo.' 'System command skipped because sudo is unavailable.' \
        'Se omite el comando global porque sudo no está disponible.' 'Системная команда пропущена, так как sudo недоступен.'
    fi
  fi
  exit 0
fi

if ! command -v "$PYTHON" >/dev/null 2>&1; then
  notice "Python não encontrado." \
    "Python not found." \
    "No se encontró Python." \
    "Python не найден." >&2
  dependency_help >&2
  exit 1
fi
if ! "$PYTHON" -c 'import sys; raise SystemExit(sys.version_info < (3, 11))' >/dev/null 2>&1; then
  notice "O RavenEye requer Python 3.11 ou superior." \
    "RavenEye requires Python 3.11 or later." \
    "RavenEye requiere Python 3.11 o posterior." \
    "Для RavenEye требуется Python 3.11 или новее." >&2
  dependency_help >&2
  exit 1
fi
if ! "$PYTHON" -c 'import pip' >/dev/null 2>&1; then
  notice "O Python selecionado não tem pip." \
    "The selected Python interpreter does not have pip." \
    "El intérprete de Python seleccionado no tiene pip." \
    "В выбранном интерпретаторе Python нет pip." >&2
  dependency_help >&2
  notice "Nenhum pacote do sistema será instalado automaticamente." \
    "No system packages will be installed automatically." \
    "No se instalarán paquetes del sistema automáticamente." \
    "Системные пакеты не будут установлены автоматически." >&2
  exit 1
fi
for required_tool in tar mktemp; do
  if ! command -v "$required_tool" >/dev/null 2>&1; then
    notice "Ferramenta necessária não encontrada: $required_tool. Instale-a pelo gerenciador $display_manager e tente novamente." \
      "Required tool missing: $required_tool. Install it with your package manager ($display_manager) and try again." \
      "Falta la herramienta $required_tool. Instálala con el gestor de paquetes ($display_manager) y vuelve a intentarlo." \
      "Отсутствует утилита $required_tool. Установите её через менеджер пакетов ($display_manager) и повторите попытку." >&2
    exit 1
  fi
done
if ! install_termux_build_dependencies; then
  notice "Falha ao preparar o toolchain de compilação do Termux; nenhuma alteração do RavenEye foi ativada." \
    "Could not prepare the Termux build tools. RavenEye was left unchanged." \
    "No se pudieron preparar las herramientas de compilación de Termux. RavenEye se mantuvo sin cambios." \
    "Не удалось подготовить средства сборки Termux. Установка RavenEye не изменена." >&2
  exit 1
fi
mkdir -p "$BIN_DIR" "$LIB_DIR"
LOCK_DIR="$LIB_DIR/.raveneye-install.lock"
if ! mkdir "$LOCK_DIR" 2>/dev/null; then
  notice "Outra instalação RavenEye está ativa ou deixou um lock em $LOCK_DIR." \
    "Another RavenEye installation is running or left a lock at $LOCK_DIR." \
    "Otra instalación de RavenEye está en curso o dejó un bloqueo en $LOCK_DIR." \
    "Другая установка RavenEye ещё выполняется или оставила каталог блокировки $LOCK_DIR." >&2
  notice "Depois de confirmar que não há instalador rodando, remova esse diretório e tente novamente." \
    "Remove this directory only after confirming that no installer is running, then try again." \
    "Elimina este directorio solo después de comprobar que no hay otro instalador en ejecución y vuelve a intentarlo." \
    "Прежде чем удалить каталог и повторить попытку, убедитесь, что другой установщик не запущен." >&2
  exit 1
fi
LOCK_HELD=1
# Mantém uma cópia-fonte autocontida e atualizável, usando execução por módulo.
ARCHIVE=
REQ=
VENDOR_STAGE=
VENDOR_BACKUP=
BROWSER_STAGE=
BROWSER_BACKUP=
SOURCE_STAGE=
SOURCE_BACKUP=
MARKER_TMP=
LAUNCHER_TMP=
HOME_TMP=
LAUNCHER_BACKUP_DIR=
SOURCE_ACTIVATED=0
SOURCE_BACKUP_CREATED=0
VENDOR_SWAPPING=0
BROWSER_SWAPPING=0
LAUNCHER_ACTIVATED=0
INSTALL_COMMITTED=0
INVENTORY_TMP=
RESTORE_FAILED=0
rollback_error() {
  RESTORE_FAILED=1
  notice 'Falha ao restaurar a instalação. Backup preservado em' 'Restore failed. Backup retained at' \
    'No se pudo restaurar la instalación. Copia de seguridad guardada en' 'Восстановление не удалось. Резервная копия сохранена в' >&2
  printf '%s\n' "$1" >&2
}
# The shell can receive TERM between a successful rename and the next
# assignment. A consumed staging path records that rename even in that gap.
restore_directory() {
  if [ ! -e "$1" ] && [ ! -L "$1" ]; then
    mv "$2" "$1" || { rollback_error "$3"; return 1; }
  fi
  if [ -d "$3" ]; then
    if [ -e "$2" ] || [ -L "$2" ]; then
      rollback_error "$3"
      return 1
    fi
    mv "$3" "$2" || rollback_error "$3"
  fi
}

restore_metadata() {
  [ -n "$1" ] && [ ! -e "$1" ] && [ ! -L "$1" ] || return 0
  if [ -f "$SOURCE_BACKUP/$2" ]; then
    mv -f "$SOURCE_BACKUP/$2" "$LIB_DIR/$2" || rollback_error "$SOURCE_BACKUP"
  else
    rm -f "$LIB_DIR/$2" || rollback_error "$SOURCE_BACKUP"
  fi
}

cleanup_temp() {
  # Finish any pending restores even if cancellation is repeated.
  trap '' HUP INT TERM
  set +e
  [ -z "$ARCHIVE" ] || rm -f "$ARCHIVE"
  [ -z "$REQ" ] || rm -f "$REQ"
  [ -z "$LAUNCHER_TMP" ] || rm -f "$LAUNCHER_TMP"
  [ -z "$HOME_TMP" ] || rm -f "$HOME_TMP"
  if [ "$INSTALL_COMMITTED" != "1" ]; then
    restore_metadata "$INVENTORY_TMP" .raveneye-files.json
    restore_metadata "$MARKER_TMP" .raveneye-install
    if [ "$SOURCE_ACTIVATED" = "1" ] && [ -n "$SOURCE_STAGE" ] && [ -d "$SOURCE_STAGE" ]; then
      for staged_path in "$SOURCE_STAGE"/* "$SOURCE_STAGE"/.[!.]* "$SOURCE_STAGE"/..?*; do
        [ -e "$staged_path" ] || [ -L "$staged_path" ] || continue
        source_name=${staged_path##*/}
        rm -rf "$LIB_DIR/$source_name"
        if [ -e "$SOURCE_BACKUP/$source_name" ] || [ -L "$SOURCE_BACKUP/$source_name" ]; then
          mv "$SOURCE_BACKUP/$source_name" "$LIB_DIR/$source_name" || rollback_error "$SOURCE_BACKUP"
        fi
      done
    fi
    if [ "$BROWSER_SWAPPING" = 1 ]; then
      restore_directory "$BROWSER_STAGE" "$BROWSER_DIR" "$BROWSER_BACKUP"
    fi
    if [ "$VENDOR_SWAPPING" = 1 ]; then
      restore_directory "$VENDOR_STAGE" "$VENDOR_DIR" "$VENDOR_BACKUP"
    fi
    if [ "$LAUNCHER_ACTIVATED" = "1" ]; then
      rm -f "$BIN_DIR/raven" "$BIN_DIR/raven.home"
      if [ -n "$LAUNCHER_BACKUP_DIR" ] && [ -d "$LAUNCHER_BACKUP_DIR" ]; then
        if [ -e "$LAUNCHER_BACKUP_DIR/raven" ]; then cp -p "$LAUNCHER_BACKUP_DIR/raven" "$BIN_DIR/raven" || rollback_error "$LAUNCHER_BACKUP_DIR"; fi
        if [ -e "$LAUNCHER_BACKUP_DIR/raven.home" ]; then cp -p "$LAUNCHER_BACKUP_DIR/raven.home" "$BIN_DIR/raven.home" || rollback_error "$LAUNCHER_BACKUP_DIR"; fi
      fi
    fi
    [ -z "$INVENTORY_TMP" ] || rm -f "$INVENTORY_TMP"
    [ -z "$MARKER_TMP" ] || rm -f "$MARKER_TMP"
    if [ -n "$VENDOR_STAGE" ] && [ -d "$VENDOR_STAGE" ]; then rm -rf "$VENDOR_STAGE"; fi
    if [ -n "$BROWSER_STAGE" ] && [ -d "$BROWSER_STAGE" ]; then rm -rf "$BROWSER_STAGE"; fi
  else
    [ -z "$VENDOR_BACKUP" ] || rm -rf "$VENDOR_BACKUP"
    [ -z "$BROWSER_BACKUP" ] || rm -rf "$BROWSER_BACKUP"
  fi
  if [ -n "$SOURCE_STAGE" ] && [ -d "$SOURCE_STAGE" ]; then rm -rf "$SOURCE_STAGE"; fi
  if [ "$RESTORE_FAILED" = 0 ]; then
    [ "$SOURCE_BACKUP_CREATED" = 0 ] || rm -rf "$SOURCE_BACKUP"
    [ -z "$LAUNCHER_BACKUP_DIR" ] || rm -rf "$LAUNCHER_BACKUP_DIR"
  fi
  if [ "${LOCK_HELD:-0}" = "1" ]; then rmdir "$LOCK_DIR" 2>/dev/null || true; fi
}
trap cleanup_temp 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

ARCHIVE=$(mktemp "${TMPDIR:-/tmp}/raveneye-install.XXXXXX") || {
  notice "Não foi possível criar um arquivo temporário para a instalação." \
    "Could not create a temporary installation file." \
    "No se pudo crear un archivo temporal para la instalación." \
    "Не удалось создать временный файл установки." >&2
  exit 1
}

SYMLINK_IN_SOURCE=$(find "$ROOT" \( -path "$ROOT/venv" -o -path "$ROOT/.venv" \) -prune -o -type l -print -quit)
if [ -n "$SYMLINK_IN_SOURCE" ]; then
  notice "A origem contém um link simbólico e não será empacotada: $SYMLINK_IN_SOURCE" \
    "Source contains a symbolic link. Packaging cancelled: $SYMLINK_IN_SOURCE" \
    "El origen contiene un enlace simbólico. Empaquetado cancelado: $SYMLINK_IN_SOURCE" \
    "Упаковка отменена из-за символической ссылки в исходном каталоге: $SYMLINK_IN_SOURCE" >&2
  exit 1
fi
# Use the same exclusions for GNU tar and other implementations. Files
# included here also become candidates for replacement and later removal.
archive_source() {
  case "$(tar --help 2>/dev/null || true)" in
    *--warning*) set -- --warning=no-timestamp ;;
    *) set -- ;;
  esac
  # bsdtar treats ./reports as a basename and would drop raveneye/reports.
  # Anchor the output directories at the root of the source tree.
  case "$(tar --version 2>/dev/null || true)" in
    *bsdtar*|*libarchive*) root_pattern='^' ;;
    *) root_pattern='./' ;;
  esac
  # Match private names consistently in both tar implementations. Transform
  # only the fixed exclusion patterns, never source or destination paths.
  "$PYTHON" -IS - "$ROOT" "$ARCHIVE" "$@" \
    --exclude='./.git' --exclude='./venv' --exclude='./.venv' --exclude='__pycache__' --exclude='*.pyc' \
    --exclude='./.pytest_cache' \
    --exclude="${root_pattern}reports" --exclude="${root_pattern}data" --exclude="${root_pattern}output" \
    --exclude='./.raveneye-*' --exclude='./_vendor' --exclude='./.playwright-browsers' --exclude='./raveneye.db*' \
    --exclude='.env' --exclude='.env.*' --exclude='.env~' \
    --exclude='raven_eye_config.json*' --exclude='raveneye_audit_log.txt*' \
    --exclude='*.db' --exclude='*.db-*' --exclude='*.db.*' \
    --exclude='.raveneye-export-*' \
    --exclude='*.sqlite' --exclude='*.sqlite-*' --exclude='*.sqlite.*' \
    --exclude='*.sqlite3' --exclude='*.sqlite3-*' --exclude='*.sqlite3.*' \
    --exclude='*.jsonl' --exclude='*.jsonl.*' --exclude='*.log' --exclude='*.log.*' \
    --exclude='./RavenEye_dorks_*.txt' --exclude='./RavenEye_dorks_resultados_*.txt' \
    --exclude='./.raveneye_trash' <<'PYTHON' || return 1
import os
import re
import sys

root, archive, *options = sys.argv[1:]
args = ["tar", "-C", root]
for option in options:
    if not option.startswith("--exclude="):
        args.append(option)
        continue
    pattern = option.removeprefix("--exclude=")
    folded = re.sub("[a-zA-Z]", lambda m: f"[{m[0].lower()}{m[0].upper()}]", pattern)
    args.append("--exclude=" + folded)
    if pattern in {"*.db", "*.sqlite", "*.sqlite3", "*.jsonl", "*.log"}:
        args.append("--exclude=" + folded + "~*")
os.execvp("tar", [*args, "-cf", archive, "."])
PYTHON

  # Only the public template belongs in the package. Avoid relying on tar
  # option ordering or an append flag that varies between implementations.
  if [ -f "$ROOT/.env.example" ]; then
    "$PYTHON" -IS - "$ARCHIVE" "$ROOT/.env.example" <<'PYTHON' || return 1
from pathlib import Path
import sys
import tarfile

sample = Path(sys.argv[2])
if sample.is_symlink() or sample.stat().st_nlink != 1:
    raise SystemExit(1)
if any(entry.name == sample.name for entry in sample.parent.iterdir()):
    with tarfile.open(sys.argv[1], "a") as archive:
        archive.add(sample, arcname=".env.example", recursive=False)
PYTHON
  fi
}
archive_source || {
  notice 'Falha ao empacotar os arquivos do RavenEye.' 'Could not package the RavenEye files.' \
    'No se pudieron empaquetar los archivos de RavenEye.' 'Не удалось упаковать файлы RavenEye.' >&2
  exit 1
}
# Dependências Python ficam dentro da instalação; headless é uma capacidade
# opcional e o Chromium é validado localmente antes de ser ativado.
# Todos os artefatos são preparados separadamente; falha de download não
# substitui o código, vendor ou browsers que já estejam ativos.
VENDOR_DIR="$LIB_DIR/_vendor"
if [ -L "$VENDOR_DIR" ] || { [ -e "$VENDOR_DIR" ] && [ ! -d "$VENDOR_DIR" ]; }; then
  notice "O destino de dependências não é um diretório seguro: $VENDOR_DIR" \
    "Unsafe dependency directory: $VENDOR_DIR" \
    "Directorio de dependencias inseguro: $VENDOR_DIR" \
    "Небезопасный каталог зависимостей: $VENDOR_DIR" >&2
  exit 1
fi
  REQ=$(build_requirements_file)
  VENDOR_STAGE=$(mktemp -d "$LIB_DIR/.raveneye-vendor.XXXXXX") || {
    notice "Não foi possível preparar o diretório temporário de dependências em $LIB_DIR." \
      "Could not prepare the temporary dependency directory in $LIB_DIR." \
      "No se pudo preparar el directorio temporal de dependencias en $LIB_DIR." \
      "Не удалось подготовить временный каталог зависимостей в $LIB_DIR." >&2
    exit 1
  }
  "$PYTHON" -m pip install --disable-pip-version-check --upgrade --target "$VENDOR_STAGE" -r "$REQ" || {
    notice "Não foi possível instalar as dependências em $VENDOR_DIR." \
      "Could not install dependencies in $VENDOR_DIR." \
      "No se pudieron instalar las dependencias en $VENDOR_DIR." \
      "Не удалось установить зависимости в $VENDOR_DIR." >&2
    notice "Verifique a rede e o gerenciador de pacotes Python e tente novamente." \
      "Check the network and the Python package manager, then try again." \
      "Comprueba la red y el gestor de paquetes de Python y vuelve a intentarlo." \
      "Проверьте соединение и менеджер пакетов Python, затем повторите попытку." >&2
    exit 1
  }
  PYTHONPATH="$VENDOR_STAGE${PYTHONPATH:+:$PYTHONPATH}" "$PYTHON" -c 'import os, requests, colorama, aiohttp, httpx, rich, click, dotenv, socks, dns, whois, tqdm, shodan, pydantic, pydantic_settings, yaml, lxml, reportlab, PIL, playwright, asyncssh, aioftp, aiosmtplib, motor, asyncpg, aiomysql, smbprotocol; import sys; __import__("uvloop") if sys.platform == "linux" and "com.termux" not in os.environ.get("PREFIX", "") else None' >/dev/null 2>&1 || {
    notice "O conjunto temporário não contém todas as dependências runtime obrigatórias; a instalação anterior foi mantida." \
      "The staged files lack required dependencies. The previous installation was kept." \
      "Faltan dependencias obligatorias en los archivos temporales. Se conservó la instalación anterior." \
      "Во временном каталоге отсутствуют обязательные зависимости. Предыдущая установка сохранена." >&2
    exit 1
  }
  BROWSER_DIR="$LIB_DIR/.playwright-browsers"
  if [ -L "$BROWSER_DIR" ] || { [ -e "$BROWSER_DIR" ] && [ ! -d "$BROWSER_DIR" ]; }; then
    notice "O diretório dos navegadores Playwright não é seguro: $BROWSER_DIR" \
      "Unsafe Playwright browser directory: $BROWSER_DIR" \
      "Directorio de navegadores de Playwright inseguro: $BROWSER_DIR" \
      "Небезопасный каталог браузеров Playwright: $BROWSER_DIR" >&2
    exit 1
  fi
  BROWSER_STAGE=$(mktemp -d "$LIB_DIR/.raveneye-browsers.XXXXXX") || {
    notice "Não foi possível preparar o diretório temporário dos navegadores." \
      "Could not prepare the temporary browser directory." \
      "No se pudo preparar el directorio temporal de los navegadores." \
      "Не удалось подготовить временный каталог браузеров." >&2
    exit 1
  }
  if [ "$IS_TERMUX" = "1" ]; then
    notice "Termux não usa o Chromium Linux do Playwright; mantendo a instalação sem headless." \
      "Termux does not use the Linux build of Chromium from Playwright. Headless rendering will remain unavailable." \
      "Termux no usa la versión de Chromium para Linux de Playwright. La instalación continuará sin renderizado en segundo plano." \
      "Termux не использует сборку Chromium для Linux из Playwright. Установка продолжится без фонового рендеринга." >&2
  elif is_debian_apt_env; then
    if ! install_playwright_chromium_with_deps; then
      notice "Playwright --with-deps falhou; tentando baixar o Chromium sem instalar dependências do sistema." \
        "Playwright --with-deps failed. Retrying the Chromium download without installing system dependencies." \
        "Falló Playwright --with-deps. Se volverá a descargar Chromium sin instalar dependencias del sistema." \
        "Ошибка Playwright --with-deps. Повторная загрузка Chromium без установки системных зависимостей." >&2
      if ! install_playwright_chromium; then
        notice "Não foi possível baixar o Chromium Playwright; a renderização headless ficará indisponível se nenhum browser existente iniciar." \
          "Could not download Chromium from Playwright. Headless rendering requires a working browser." \
          "No se pudo descargar Chromium de Playwright. El renderizado en segundo plano requiere un navegador que funcione." \
          "Не удалось загрузить Chromium из Playwright. Для фонового рендеринга требуется работающий браузер." >&2
      fi
    fi
  else
    if ! install_browser_system_dependencies; then
      notice "Não foi possível instalar Chromium nativo pelo gerenciador $display_manager; tentando o Chromium do Playwright." \
        "Could not install Chromium with $display_manager. Trying the Playwright build." \
        "No se pudo instalar Chromium con $display_manager. Se probará la versión de Playwright." \
        "Не удалось установить Chromium через $display_manager. Проверяем версию из Playwright." >&2
    fi
    if system_chromium_available; then
      notice "Usando Chromium fornecido pela distro; Playwright manterá o driver Python no runtime do RavenEye." \
        "Using the system Chromium and the Playwright Python driver included with RavenEye." \
        "Se usa Chromium del sistema y el controlador de Python de Playwright incluido en RavenEye." \
        "Используются системный Chromium и драйвер Playwright для Python из поставки RavenEye."
    elif ! install_playwright_chromium; then
      notice "Não foi possível baixar Chromium Playwright; a renderização headless ficará indisponível se nenhum browser existente iniciar." \
        "Could not download Chromium from Playwright. Headless rendering requires a working browser." \
        "No se pudo descargar Chromium de Playwright. El renderizado en segundo plano requiere un navegador que funcione." \
        "Не удалось загрузить Chromium из Playwright. Для фонового рендеринга требуется работающий браузер." >&2
    fi
  fi

  SOURCE_STAGE=$(mktemp -d "$LIB_DIR/.raveneye-source.XXXXXX") || {
    notice "Não foi possível preparar a cópia temporária do código." \
      "Could not prepare a temporary copy of the source code." \
      "No se pudo preparar una copia temporal del código fuente." \
      "Не удалось подготовить временную копию исходного кода." >&2
    exit 1
  }
  tar -C "$SOURCE_STAGE" -xf "$ARCHIVE" || {
    notice "Falha ao validar a cópia temporária do código." \
      "Could not verify the temporary source copy." \
      "No se pudo verificar la copia temporal del código." \
      "Не удалось проверить временную копию исходного кода." >&2
    exit 1
  }
  HEADLESS_AVAILABLE=0
  if [ "$IS_TERMUX" = "1" ]; then
    rm -rf "$BROWSER_STAGE"
    BROWSER_STAGE=
  elif run_chromium_smoke_test "$SOURCE_STAGE" "$VENDOR_STAGE" "$BROWSER_STAGE"; then
    HEADLESS_AVAILABLE=1
  elif [ -d "$BROWSER_DIR" ] && run_chromium_smoke_test "$SOURCE_STAGE" "$VENDOR_STAGE" "$BROWSER_DIR"; then
    notice "O Chromium novo falhou; mantendo o browser ativo que passou no smoke test." \
      "The new Chromium failed the local check. Keeping the working browser." \
      "El nuevo Chromium no superó la comprobación local. Se conserva el navegador que funciona." \
      "Новый Chromium не прошёл локальную проверку. Сохранён рабочий браузер." >&2
    rm -rf "$BROWSER_STAGE"
    BROWSER_STAGE=
    HEADLESS_AVAILABLE=1
  else
    notice "Nenhum Chromium headless passou no fixture local; a instalação seguirá sem renderização JS." \
      "No headless browser passed the local check. Installation will continue without JavaScript rendering." \
      "Ningún navegador sin interfaz superó la prueba local. La instalación continuará sin renderizado de JavaScript." \
      "Ни один фоновый браузер не прошёл локальную проверку. Установка продолжится без рендеринга JavaScript." >&2
    notice "Crawler estático e outros módulos continuam disponíveis; 'raven doctor' mostrará essa capacidade como opcional." \
      "The other modules remain available. The local diagnostic lists browser rendering as optional." \
      "Los demás módulos siguen disponibles. El diagnóstico local muestra el renderizado como opcional." \
      "Остальные модули доступны. В локальной диагностике рендеринг отмечен как необязательный." >&2
    rm -rf "$BROWSER_STAGE"
    BROWSER_STAGE=
  fi
  STAGED_MARKER=$(PYTHONPATH="$SOURCE_STAGE:$VENDOR_STAGE${PYTHONPATH:+:$PYTHONPATH}" \
    PLAYWRIGHT_BROWSERS_PATH="$BROWSER_STAGE" version_marker "$PYTHON" "$SOURCE_STAGE/RavenEye.py") || {
      notice "O código novo não passou na verificação local de inicialização; a instalação ativa foi preservada." \
        "The new code failed the local startup check. The current installation was kept." \
        "El código nuevo no superó la comprobación local de inicio. Se conservó la instalación actual." \
        "Новый код не прошёл локальную проверку запуска. Текущая установка сохранена." >&2
      exit 1
    }

  VENDOR_BACKUP="$LIB_DIR/.raveneye-vendor-backup.$$"
  BROWSER_BACKUP="$LIB_DIR/.raveneye-browsers-backup.$$"
  SOURCE_BACKUP="$LIB_DIR/.raveneye-source-backup.$$"
  if [ -e "$VENDOR_BACKUP" ] || [ -L "$VENDOR_BACKUP" ] ||
     [ -e "$BROWSER_BACKUP" ] || [ -L "$BROWSER_BACKUP" ] ||
     [ -e "$SOURCE_BACKUP" ] || [ -L "$SOURCE_BACKUP" ]; then
    notice "Diretório temporário de backup já existe; instalação bloqueada." \
      "The temporary backup directory already exists. Installation stopped." \
      "El directorio temporal de respaldo ya existe. Se detuvo la instalación." \
      "Временный каталог резервной копии уже существует. Установка остановлена." >&2
    exit 1
  fi
  mkdir "$SOURCE_BACKUP" || { notice "Não foi possível preparar backup do código atual." \
    "Could not back up the current code." \
    "No se pudo guardar una copia del código actual." \
    "Не удалось создать резервную копию текущего кода." >&2; exit 1; }
  SOURCE_BACKUP_CREATED=1
  for staged_path in "$SOURCE_STAGE"/* "$SOURCE_STAGE"/.[!.]* "$SOURCE_STAGE"/..?*; do
    [ -e "$staged_path" ] || [ -L "$staged_path" ] || continue
    source_name=${staged_path##*/}
    if [ -e "$LIB_DIR/$source_name" ] || [ -L "$LIB_DIR/$source_name" ]; then
      cp -a "$LIB_DIR/$source_name" "$SOURCE_BACKUP/$source_name" || {
        notice "Não foi possível preservar $source_name; instalação cancelada." \
          "Could not preserve $source_name. Installation cancelled." \
          "No se pudo conservar $source_name. Instalación cancelada." \
          "Не удалось сохранить $source_name. Установка отменена." >&2
        exit 1
      }
    fi
  done

  # Retain the staging names until both the files and inventory are committed.
  if [ -n "$BROWSER_STAGE" ]; then
    BROWSER_SWAPPING=1
    if [ -d "$BROWSER_DIR" ]; then
      mv "$BROWSER_DIR" "$BROWSER_BACKUP" || { notice "Não foi possível preservar os browsers ativos." \
        "Could not back up the active browsers." \
        "No se pudo guardar una copia de los navegadores activos." \
        "Не удалось создать резервную копию используемых браузеров." >&2; exit 1; }
    fi
    if ! mv "$BROWSER_STAGE" "$BROWSER_DIR"; then
      notice 'Falha ao substituir os arquivos do navegador.' 'Could not replace the browser files.' \
        'No se pudieron reemplazar los archivos del navegador.' 'Не удалось заменить файлы браузера.' >&2
      exit 1
    fi
  fi

  VENDOR_SWAPPING=1
  if [ -e "$VENDOR_DIR" ]; then
    mv "$VENDOR_DIR" "$VENDOR_BACKUP" || { notice "Não foi possível preservar as dependências atuais." \
      "Could not back up the current dependencies." \
      "No se pudo guardar una copia de las dependencias actuales." \
      "Не удалось создать резервную копию текущих зависимостей." >&2; exit 1; }
  fi
  if ! mv "$VENDOR_STAGE" "$VENDOR_DIR"; then
    notice 'Falha ao substituir as dependências.' 'Could not replace the dependencies.' \
      'No se pudieron reemplazar las dependencias.' 'Не удалось заменить зависимости.' >&2
    exit 1
  fi

  SOURCE_ACTIVATED=1
  # Only retire known distribution files. Source backups above cover each
  # affected top-level directory until the launcher check succeeds.
  "$PYTHON" -I - "$LIB_DIR" "$SOURCE_STAGE" <<'PYTHON' || exit 1
import sys
from pathlib import Path

installed, staged = (Path(arg).resolve() for arg in sys.argv[1:])
retired = {
    "docs": (
        "scanner-quality.md",
        "scanner-template-schema-v1.md",
    ),
    "examples": (
        "sample_report.pdf",
    ),
    "raveneye/core": (
        "orchestrator.py",
    ),
    "raveneye/crawler": (
        "security_txt.py",
    ),
    "raveneye/database": (
        "__init__.py",
        "async_repository.py",
        "db.py",
        "migrator.py",
        "models.py",
        "repository.py",
    ),
    "raveneye/database/migrations": (
        "001_initial.sql",
        "002_security_indexes.sql",
        "003_finding_history.sql",
        "004_finding_evidence.sql",
    ),
    "raveneye/reports": (
        "base.py",
        "csv.py",
        "html.py",
        "json.py",
        "markdown.py",
        "txt.py",
    ),
    "raveneye/scanner": (
        "__init__.py",
        "active_safe.py",
        "api_security.py",
        "cve_correlator.py",
        "endpoint_checks.py",
        "engine.py",
        "fingerprint.py",
        "passive_checks.py",
        "pipeline.py",
        "safe_vuln_checks.py",
        "template_engine.py",
    ),
    "raveneye/scanner/confirmations": (
        "__init__.py",
        "cmdi.py",
        "idor.py",
        "safe.py",
        "sqli.py",
        "ssrf.py",
        "ssti.py",
        "xss.py",
        "xxe.py",
    ),
    "raveneye/scanner/templates": (
        "exposed-debug.yaml",
        "security-headers.yaml",
    ),
    "raveneye_pkg": (
        "vuln_scanner.py",
    ),
    "tests/cli": (
        "test_scan_cli_inputs.py",
    ),
    "tests/core": (
        "test_orchestrator.py",
    ),
    "tests/database": (
        "test_async_repository.py",
        "test_database_and_risk.py",
    ),
    "tests/reports": (
        "test_html_report.py",
    ),
    "tests/scanner": (
        "test_cookie_analysis.py",
        "test_csrf_form_classification.py",
        "test_cve_ranges_and_provenance.py",
        "test_endpoint_and_security_txt.py",
        "test_evidence_correlation.py",
        "test_evidence_taxonomy.py",
        "test_extended_security_checks.py",
        "test_fingerprinting_and_cve.py",
        "test_http_security_headers.py",
        "test_legacy_vuln_scanner_safety.py",
        "test_openapi_and_sitemap.py",
        "test_passive_checks.py",
        "test_passive_false_positive_fixtures.py",
        "test_safe_category_signatures.py",
        "test_scan_pipeline_and_repository.py",
        "test_scanner_authorization.py",
        "test_template_schema.py",
        "test_templates_and_graphql.py",
    ),
}
for directory, files in retired.items():
    if not (staged / Path(directory).parts[0]).is_dir():
        continue
    parent = installed / directory
    if parent.resolve() != parent:
        from os import environ
        labels = {
            "en": "Unexpected symbolic link",
            "pt": "Link simbólico inesperado",
            "es": "Enlace simbólico inesperado",
            "ru": "Неожиданная символическая ссылка",
        }
        label = labels.get(environ.get("RAVENEYE_LANG") or "en", labels["pt"])
        raise SystemExit(f"{label}: {parent}")
    for name in files:
        old = parent / name
        if not (staged / directory / name).exists() and old.is_file() and not old.is_symlink():
            old.unlink()
PYTHON
  tar -C "$LIB_DIR" -xf "$ARCHIVE" || {
    notice "Falha ao ativar o código novo; o instalador restaurará a versão anterior." \
      "Could not activate the new code. The installer will try to restore the previous version." \
      "No se pudo activar el código nuevo. El instalador intentará restaurar la versión anterior." \
      "Не удалось активировать новый код. Установщик попытается восстановить предыдущую версию." >&2
    exit 1
  }
  # Snapshot the marker and inventory together before publishing either.
  for metadata in .raveneye-install .raveneye-files.json; do
    if [ -e "$LIB_DIR/$metadata" ] || [ -L "$LIB_DIR/$metadata" ]; then
      if [ -L "$LIB_DIR/$metadata" ] || [ ! -f "$LIB_DIR/$metadata" ] ||
         ! cp -p "$LIB_DIR/$metadata" "$SOURCE_BACKUP/$metadata"; then
        notice 'Falha ao preservar os metadados da instalação.' 'Could not preserve installation metadata.' \
          'No se pudieron conservar los metadatos de instalación.' 'Не удалось сохранить данные установки.' >&2
        exit 1
      fi
    fi
  done
  MARKER_TMP=$(mktemp "$LIB_DIR/.raveneye-install.XXXXXX") || {
    notice "Não foi possível criar o marcador de instalação." \
      "Could not create the installation marker." \
      "No se pudo crear el marcador de instalación." \
      "Не удалось создать маркер установки." >&2
    exit 1
  }
  printf '%s\n' "$STAGED_MARKER" > "$MARKER_TMP"
  chmod 600 "$MARKER_TMP"
  mv -f "$MARKER_TMP" "$LIB_DIR/.raveneye-install"
PYTHONPATH="$VENDOR_DIR${PYTHONPATH:+:$PYTHONPATH}" "$PYTHON" -c 'import bs4' >/dev/null 2>&1 || {
  notice "A instalação não tem a dependência obrigatória beautifulsoup4 (bs4)." \
    "Required dependency beautifulsoup4 (bs4) is missing." \
    "Falta la dependencia obligatoria beautifulsoup4 (bs4)." \
    "Отсутствует обязательная зависимость beautifulsoup4 (bs4)." >&2
  dependency_help >&2
  notice "Execute novamente o instalador com uma conexão disponível para instalar o pacote completo." \
    "Run the installer again when a connection is available to complete the installation." \
    "Ejecuta el instalador de nuevo cuando tengas conexión para completar la instalación." \
    "Для завершения установки повторно запустите установщик при наличии соединения." >&2
  exit 1
}

install_launcher() {
  destination_dir=$1
  destination="$destination_dir/raven"
  destination_home="$destination.home"
  [ ! -L "$destination_home" ] || { notice "O arquivo lateral do launcher é link simbólico: $destination_home" \
    "The location file is a symbolic link: $destination_home" \
    "El archivo de ubicación es un enlace simbólico: $destination_home" \
    "Файл пути является символической ссылкой: $destination_home" >&2; return 1; }
  if [ -e "$destination_home" ] && ! launcher_is_raveneye "$destination"; then
    notice "O arquivo lateral já existe sem um launcher RavenEye correspondente: $destination_home" \
      "A location file already exists without a matching RavenEye command: $destination_home" \
      "Ya existe un archivo de ubicación sin el comando de RavenEye correspondiente: $destination_home" \
      "Файл пути уже существует, но соответствующая команда RavenEye отсутствует: $destination_home" >&2
    return 1
  fi
  LAUNCHER_TMP=$(mktemp "$destination_dir/.raveneye-launcher.XXXXXX") || return 1
  HOME_TMP=$(mktemp "$destination_dir/.raveneye-home.XXXXXX") || return 1
  if [ -e "$destination" ] && ! launcher_is_raveneye "$destination"; then
    notice "Já existe um comando não RavenEye em $destination; ele não será sobrescrito." \
      "An unrelated command already exists at $destination. It will be kept." \
      "Ya existe otro comando en $destination. Se conservará." \
      "По пути $destination уже есть другая команда. Файл сохранён." >&2
    return 1
  fi
  # Calling a function in an OR-list disables automatic exit on errors.
  cp "$ROOT/installer/raven" "$LAUNCHER_TMP" || return 1
  printf '%s\n' "$LIB_DIR" > "$HOME_TMP" || return 1
  chmod 755 "$LAUNCHER_TMP" || return 1
  chmod 644 "$HOME_TMP" || return 1
  mv -f "$HOME_TMP" "$destination_home" || return 1
  HOME_TMP=
  mv -f "$LAUNCHER_TMP" "$destination" || return 1
  LAUNCHER_TMP=
}

LAUNCHER_BACKUP_DIR=$(mktemp -d "$BIN_DIR/.raveneye-launcher-backup.XXXXXX") || {
  notice "Não foi possível preservar o launcher anterior." \
    "Could not back up the previous command." \
    "No se pudo guardar una copia del comando anterior." \
    "Не удалось создать резервную копию предыдущей команды." >&2
  exit 1
}
if [ -e "$BIN_DIR/raven" ]; then cp -p "$BIN_DIR/raven" "$LAUNCHER_BACKUP_DIR/raven"; fi
if [ -e "$BIN_DIR/raven.home" ]; then cp -p "$BIN_DIR/raven.home" "$LAUNCHER_BACKUP_DIR/raven.home"; fi
LAUNCHER_ACTIVATED=1
install_launcher "$BIN_DIR" || {
  notice 'A gravação do comando local falhou. Atualização cancelada.' \
    'Could not save the local command. Update cancelled.' \
    'No se pudo guardar el comando local. Actualización cancelada.' \
    'Не удалось сохранить локальную команду. Обновление отменено.' >&2
  exit 1
}
if ! active_marker=$(version_marker "$BIN_DIR/raven") || [ "$active_marker" != "$STAGED_MARKER" ]; then
  notice "O comando não confirmou a versão esperada no teste local de inicialização." \
    "The local startup check could not confirm the expected version." \
    "La comprobación local de inicio no confirmó la versión esperada." \
    "Локальная проверка запуска не подтвердила ожидаемую версию." >&2
  exit 1
fi
# Record only files supplied by this install. Never inventory user data.
INVENTORY_TMP=$(mktemp "$LIB_DIR/.raveneye-inventory.XXXXXX") || exit 1
"$PYTHON" -IS - "$SOURCE_STAGE" "$LIB_DIR" "$BROWSER_SWAPPING" > "$INVENTORY_TMP" <<'PYTHON' || exit 1
import hashlib
import json
from itertools import chain
from pathlib import Path
import sys

source, library = map(Path, sys.argv[1:3])
entries = {}
def inventory(root, base):
    for path in chain([root], root.rglob("*")):
        if path == base or path.is_symlink():
            continue
        name = path.relative_to(base).as_posix()
        if path.is_dir():
            entries[name] = None
        elif path.is_file():
            with path.open("rb") as f:
                entries[name] = hashlib.file_digest(f, "sha256").hexdigest()

inventory(source, source)
inventory(library / "_vendor", library)
if sys.argv[3] == "1":
    inventory(library / ".playwright-browsers", library)
if "RavenEye.py" not in entries:
    raise SystemExit(1)
json.dump(entries, sys.stdout)
PYTHON
[ ! -L "$LIB_DIR/.raveneye-files.json" ] && [ ! -d "$LIB_DIR/.raveneye-files.json" ] || exit 1
mv -f "$INVENTORY_TMP" "$LIB_DIR/.raveneye-files.json" || exit 1
INSTALL_COMMITTED=1
case ":$PATH:" in *":$BIN_DIR:"*) ;; *) notice "Instalado. Adicione $BIN_DIR ao PATH para usar 'raven' em novos terminais." \
  "Installed. The command directory $BIN_DIR is outside PATH." \
  "Instalación completada. El directorio de comandos $BIN_DIR no está en PATH." \
  "Установка завершена. Каталог команд $BIN_DIR не входит в PATH." ;; esac
notice "RavenEye instalado em modo usuário com o pacote completo (core + full + protocolos)." \
  "RavenEye installed for the current user with the full package." \
  "RavenEye se instaló con el paquete completo para el usuario actual." \
  "RavenEye установлен для текущего пользователя с полным набором компонентов."
notice "Sem argumentos, 'raven' abre o menu interativo (estilo nmap)." \
  "The raven command opens the interactive menu when called without arguments." \
  "El comando raven sin argumentos abre el menú interactivo." \
  "Команда raven без аргументов открывает интерактивное меню."
if [ "${HEADLESS_AVAILABLE:-0}" = "1" ]; then
  notice "Renderização headless Chromium: validada com fixture local." \
    "Headless Chromium passed the local rendering check." \
    "Chromium sin interfaz superó la comprobación local de renderizado." \
    "Фоновый Chromium прошёл локальную проверку рендеринга."
else
  notice "Renderização headless não disponível neste sistema; crawler estático e os demais módulos continuam instalados." \
    "Headless rendering is unavailable on this system. The other modules remain installed." \
    "El renderizado en segundo plano no está disponible en este sistema. Los demás módulos siguen instalados." \
    "Фоновый рендеринг в этой системе недоступен. Остальные модули установлены."
fi

# A cópia do comando global e a identidade de uma sessão são independentes.
configure_sudo_wrapper() {
  sudo mkdir -p "$SYSTEM_BIN_DIR" &&
    sudo cp "$BIN_DIR/raven" "$SYSTEM_BIN_DIR/raven" &&
    sudo cp "$BIN_DIR/raven.home" "$SYSTEM_BIN_DIR/raven.home" &&
    sudo chmod 755 "$SYSTEM_BIN_DIR/raven" &&
    sudo chmod 644 "$SYSTEM_BIN_DIR/raven.home"
}

if [ "$IS_TERMUX" != "1" ]; then
  if ! check_system_command >&2; then
    : # An existing command was preserved. The local installation is independent.
  elif command -v sudo >/dev/null 2>&1; then
    notice 'A cópia do comando global pode pedir autorização.' \
      'Copying the system command may require approval.' \
      'La copia del comando global puede requerir autorización.' \
      'Для копирования системной команды может потребоваться разрешение.'
    if configure_sudo_wrapper && "$SYSTEM_BIN_DIR/raven" --version >/dev/null 2>&1; then
      notice 'O comando global respondeu a --version. Os privilégios administrativos não foram testados.' \
        'The system command responded to --version. Administrative privileges were not tested.' \
        'El comando global respondió a --version. No se comprobaron los permisos de administrador.' \
        'Системная команда ответила на --version. Права администратора не проверялись.'
    else
      notice 'Não foi possível confirmar a instalação do comando global.' \
        'Could not verify the system command installation.' \
        'No se pudo verificar la instalación del comando global.' \
        'Не удалось проверить установку системной команды.' >&2
    fi
  else
    notice 'Comando global ignorado. O sistema não tem sudo.' \
      'System command skipped. sudo is unavailable.' \
      'Se omitió el comando global. sudo no está disponible.' \
      'Установка системной команды пропущена. sudo недоступен.'
  fi
else
  notice 'Termux usa o comando local.' 'Termux uses the local command.' \
    'Termux usa el comando local.' 'Termux использует локальную команду.'
fi
notice "Para desinstalar:" \
  "To uninstall" \
  "Para desinstalar" \
  "Удаление"
printf '  sh %s/installer/uninstall.sh\n' "$LIB_DIR"
