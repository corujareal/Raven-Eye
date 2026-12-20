#!/usr/bin/env sh
# RavenEye — remove only an installation identified as RavenEye.
set -eu

# Keep removal available if the application or its dependencies are damaged.
language=${RAVENEYE_LANG:-}
settings=raven_eye_config.json
case "${XDG_CONFIG_HOME:-}" in
  /*) profile="$XDG_CONFIG_HOME/raveneye/$settings" ;;
  *) case "${HOME:-}" in
       /*) profile="$HOME/.config/raveneye/$settings" ;;
       *) profile="" ;;
     esac ;;
esac
if [ "${RAVENEYE_PORTABLE:-0}" != 1 ]; then
  if [ -z "$profile" ] || [ -f "$profile" ]; then settings=$profile; fi
fi
if [ -z "$language" ] && [ -f "$settings" ] && [ ! -L "$settings" ] &&
   command -v python3 >/dev/null 2>&1; then
  language=$(python3 -IS -c '
import json, sys
with open(sys.argv[1], encoding="utf-8") as stream:
    code = json.loads(stream.read(1048576)).get("language", "")
    print(code.strip().lower() if isinstance(code, str) and code.strip().lower() in ("pt", "en", "es", "ru") else "pt")
' "$settings" 2>/dev/null) || language=pt
fi
language=${language:-en}

# Strings are literal arguments. Never use user input as shell code or a format.
choose() {
  case "$language" in
    en) printf '%s' "$2" ;;
    es) printf '%s' "$3" ;;
    ru) printf '%s' "$4" ;;
    *)  printf '%s' "$1" ;;
  esac
}

msg() {
  case "$1" in
    usage) choose 'Uso' 'Usage' 'Uso' 'Использование' ;;
    options) choose 'Opções' 'Options' 'Opciones' 'Параметры' ;;
    default) choose 'Por padrão' 'By default' 'Por defecto' 'По умолчанию' ;;
    user) choose 'Remove a instalação do usuário.' 'Remove the user installation.' 'Elimina la instalación del usuario.' 'Удалить пользовательскую установку.' ;;
    system) choose 'Remove o comando global do RavenEye com root.' 'Remove the system command as root.' 'Elimina el comando global como root.' 'Удалить системную команду от имени root.' ;;
    all) choose 'Remove a instalação do usuário e, com root, o comando global.' 'Remove the user installation and, as root, the system command.' 'Elimina la instalación del usuario y, como root, el comando global.' 'Удалить пользовательскую установку и, от имени root, системную команду.' ;;
    preview) choose 'Mostra o que seria removido, sem alterar arquivos.' 'Preview removals without changing any files.' 'Muestra lo que se eliminaría sin modificar archivos.' 'Показать план удаления без изменения файлов.' ;;
    yes) choose 'Dispensa a confirmação.' 'Skip confirmation.' 'Omite la confirmación.' 'Не запрашивать подтверждение.' ;;
    help) choose 'Mostra esta ajuda.' 'Show this help.' 'Muestra esta ayuda.' 'Показать эту справку.' ;;
    environment) choose 'Variáveis de ambiente' 'Environment variables' 'Variables de entorno' 'Переменные окружения' ;;
    invalid) choose 'Opção desconhecida' 'Unknown option' 'Opción desconocida' 'Неизвестный параметр' ;;
    missing) choose 'não detectado' 'not detected' 'no detectado' 'не обнаружен' ;;
    ordinary) choose 'sem root' 'non-root' 'sin root' 'без прав root' ;;
    os) choose 'Ambiente' 'Environment' 'Entorno' 'Среда' ;;
    privilege) choose 'Privilégio' 'Privileges' 'Privilegios' 'Права' ;;
    manager) choose 'Gerenciador de pacotes' 'Package manager' 'Gestor de paquetes' 'Менеджер пакетов' ;;
    absolute) choose 'O caminho precisa ser absoluto.' 'The path must be absolute.' 'La ruta debe ser absoluta.' 'Требуется абсолютный путь.' ;;
    unsafe) choose 'O caminho deve ser direto, sem links simbólicos nem componentes relativos.' 'Use a direct path without symbolic links or relative components.' 'Usa una ruta directa sin enlaces simbólicos ni componentes relativos.' 'Укажите прямой путь без символических ссылок и относительных компонентов.' ;;
    newline) choose 'O caminho contém uma quebra de linha.' 'The path contains a line break.' 'La ruta contiene un salto de línea.' 'Путь содержит перевод строки.' ;;
    protected) choose 'Diretório protegido. Remoção cancelada.' 'Protected directory. Removal cancelled.' 'Directorio protegido. Eliminación cancelada.' 'Защищённый каталог. Удаление отменено.' ;;
    link) choose 'Link simbólico encontrado. Remoção cancelada.' 'Symbolic link found. Removal cancelled.' 'Se encontró un enlace simbólico. Eliminación cancelada.' 'Обнаружена символическая ссылка. Удаление отменено.' ;;
    foreign) choose 'O comando existente não foi identificado como RavenEye e será preservado.' 'The existing command could not be identified as RavenEye and will be kept.' 'El comando existente no se identificó como RavenEye y se conservará.' 'Не удалось подтвердить принадлежность команды RavenEye. Файл сохранён.' ;;
    unknown) choose 'Instalação não confirmada. A pasta será preservada.' 'Installation not verified. The directory will be kept.' 'No se verificó la instalación. Se conservará el directorio.' 'Установка не подтверждена. Каталог сохранён.' ;;
    mismatch) choose 'Não foi possível confirmar o arquivo raven.home desta instalação. Remoção cancelada.' 'Could not verify raven.home for this installation. Removal cancelled.' 'No se pudo verificar raven.home para esta instalación. Eliminación cancelada.' 'Не удалось проверить файл raven.home для этой установки. Удаление отменено.' ;;
    absent) choose 'Nenhuma instalação do RavenEye encontrada.' 'No RavenEye installation found.' 'No se encontró ninguna instalación de RavenEye.' 'Установка RavenEye не найдена.' ;;
    plan) choose 'Arquivos que serão removidos' 'Files to remove' 'Archivos que se eliminarán' 'Файлы для удаления' ;;
    launcher) choose 'Comando e arquivo de localização associado' 'Command and its location file' 'Comando y archivo de ubicación asociado' 'Команда и файл пути' ;;
    library) choose 'Código e dependências da instalação' 'Installed code and dependencies' 'Código y dependencias de la instalación' 'Установленный код и зависимости' ;;
    dry) choose 'Simulação concluída, nenhum arquivo foi alterado.' 'Preview complete, no files changed.' 'Simulación completada, no se modificó ningún archivo.' 'Предварительный просмотр завершён. Файлы не изменены.' ;;
    confirm_user) choose 'Remover a instalação do usuário?' 'Remove the user installation?' '¿Eliminar la instalación del usuario?' 'Удалить пользовательскую установку?' ;;
    cancel) choose 'Cancelado.' 'Cancelled.' 'Cancelado.' 'Отменено.' ;;
    retained) choose 'Arquivos pessoais ou sem inventário preservados em' 'Personal or untracked files retained in' 'Archivos personales o sin inventario conservados en' 'Личные файлы и файлы без описи сохранены в' ;;
    removed) choose 'Instalação de usuário removida.' 'User installation removed.' 'Instalación del usuario eliminada.' 'Пользовательская установка удалена.' ;;
    absent_system) choose 'Nenhum comando global encontrado.' 'No system command found.' 'No se encontró el comando global.' 'Системная команда не найдена.' ;;
    need_root) choose 'A remoção do comando global requer root.' 'Removing the system command requires root.' 'Se requiere root para eliminar el comando global.' 'Для удаления системной команды нужны права root.' ;;
    confirm_system) choose 'Remover o comando global do RavenEye?' 'Remove the RavenEye system command?' '¿Eliminar el comando global de RavenEye?' 'Удалить системную команду RavenEye?' ;;
    removed_system) choose 'Comando global removido.' 'System command removed.' 'Comando global eliminado.' 'Системная команда удалена.' ;;
    kept) choose 'O comando global foi preservado por falta de privilégios.' 'The system command was kept due to insufficient privileges.' 'Se conservó el comando global por falta de privilegios.' 'Системная команда сохранена из-за недостатка прав.' ;;
  esac
}

notice() {
  key=$1
  shift
  printf '%s' "$(msg "$key")"
  for value in "$@"; do printf '  %s' "$value"; done
  printf '\n'
}

usage() {
  cat <<EOF
$(msg usage)  sh installer/uninstall.sh

$(msg options)
  $(msg default)  $(msg user)
  --system-wrapper    $(msg system)
  --all               $(msg all)
  --dry-run           $(msg preview)
  -y, --yes           $(msg yes)
  -h, --help          $(msg help)

$(msg environment)
  RAVENEYE_BIN_DIR, RAVENEYE_LIB_DIR, RAVENEYE_SYSTEM_BIN_DIR
  RAVENEYE_LANG  (pt, en, es, ru)
EOF
}

MODE=user
ASSUME_YES=0
DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    -h|--help) usage; exit 0 ;;
    --system-wrapper) MODE=system ;;
    --all) MODE=all ;;
    --dry-run) DRY_RUN=1 ;;
    -y|--yes) ASSUME_YES=1 ;;
    *) notice invalid "$arg" >&2; usage >&2; exit 2 ;;
  esac
done

is_termux_env() {
  case "${PREFIX:-}" in *com.termux*) return 0 ;; *) return 1 ;; esac
}

read_os_release_field() {
  field=$1
  release_file=/etc/os-release
  [ -r "$release_file" ] || release_file=/usr/lib/os-release
  [ -r "$release_file" ] || return 0
  value=$(sed -n "s/^${field}=//p" "$release_file" | head -n 1)
  value=${value#\"}; value=${value%\"}
  value=${value#\'}; value=${value%\'}
  printf '%s' "$value"
}

detect_environment() {
  if is_termux_env; then distro=Termux; else distro=$(read_os_release_field PRETTY_NAME); fi
  [ -n "$distro" ] || distro=$(uname -s 2>/dev/null || printf 'Unix')
  manager=$(msg missing)
  if is_termux_env && command -v pkg >/dev/null 2>&1; then manager='pkg (Termux)'; else
    for candidate in apt-get dnf yum pacman zypper apk brew pkg; do
      if command -v "$candidate" >/dev/null 2>&1; then manager=$candidate; break; fi
    done
  fi
  if [ "$(id -u)" -eq 0 ]; then privilege=root; else privilege=$(msg ordinary); fi
  notice os "$distro"
  notice privilege "$privilege"
  notice manager "$manager"
}

validate_absolute_path() {
  label=$1
  candidate=$2
  case "$candidate" in
    /*) ;;
    *) notice absolute "$label" "$candidate" >&2; return 1 ;;
  esac
  case "$candidate" in *//*|*/../*|*/..|*/./*|*/.|*/)
    notice unsafe "$label" "$candidate" >&2
    return 1
    ;;
  esac
  case "$candidate" in *'
'*) notice newline "$label" >&2; return 1 ;; esac
  # Refuse links anywhere in the directory chain, including a linked parent.
  component=$candidate
  while [ -n "$component" ] && [ "$component" != / ]; do
    if [ -L "$component" ]; then
      notice link "$component" >&2
      return 1
    fi
    component=${component%/*}
  done
}

resolve_target_home() {
  if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ] && ! is_termux_env; then
    resolved=$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6 || true)
    if [ -z "$resolved" ] && [ -r /etc/passwd ]; then
      resolved=$(awk -F: -v name="$SUDO_USER" '$1 == name { print $6; exit }' /etc/passwd)
    fi
    printf '%s' "$resolved"
  else
    printf '%s' "${HOME:-}"
  fi
}

single_regular_file() {
  [ ! -L "$1" ] && [ -f "$1" ] &&
    [ "$(find "$1" -prune -links 1 -print 2>/dev/null)" = "$1" ]
}

check_command_files() {
  single_regular_file "$1" && grep -Fx 'RAVENEYE_LAUNCHER=1' "$1" >/dev/null 2>&1 || {
    notice foreign "$1" >&2
    return 1
  }
  if [ -e "$1.home" ] || [ -L "$1.home" ]; then
    if ! single_regular_file "$1.home" || [ "$(sed -n '$=' "$1.home" 2>/dev/null)" != 1 ] ||
       [ "$(sed -n '1p' "$1.home" 2>/dev/null)" != "$2" ]; then
      notice mismatch "$1.home" >&2
      return 1
    fi
  fi
}

install_is_raveneye() {
  directory=$1
  [ -d "$directory" ] && [ ! -L "$directory" ] || return 1
  # A source checkout also has RavenEye.py. Only the installer writes this marker.
  marker="$directory/.raveneye-install"
  [ ! -e "$directory/.git" ] && [ ! -L "$directory/.git" ] || return 1
  [ ! -e "$directory/.raveneye-install.lock" ] && [ ! -L "$directory/.raveneye-install.lock" ] || return 1
  single_regular_file "$marker" || return 1
  # A marker is a single version line, not an arbitrary document mentioning RavenEye.
  [ "$(sed -n '$=' "$marker")" = 1 ] &&
    grep -Eq '^RavenEye [0-9]+[.][0-9]+[.][0-9]+$' "$marker"
}

confirm() {
  [ "$DRY_RUN" = 1 ] && return 0
  [ "$ASSUME_YES" = 1 ] && return 0
  printf '%s [y/N] ' "$1"
  read -r reply || reply=
  case "$reply" in [yY]|[yY][eE][sS]) return 0 ;; *) return 1 ;; esac
}

# Use only the standard library. Never import code from the target directory.
process_inventory() {
  manifest="$LIB_DIR/.raveneye-files.json"
  [ ! -L "$manifest" ] || return 1
  if [ ! -e "$manifest" ]; then
    if [ "$1" = remove ]; then notice retained "$LIB_DIR"; fi
    return 0
  fi
  single_regular_file "$manifest" || return 1
  "${PYTHON:-python3}" -IS - "$LIB_DIR" "$1" <<'PYTHON' || return 1
import hashlib
import json
from pathlib import Path
import re
import sys

root = Path(sys.argv[1])
inventory = root / ".raveneye-files.json"
marker = root / ".raveneye-install"

def unique_entries(pairs):
    items = dict(pairs)
    if len(items) != len(pairs):
        raise ValueError
    return items

try:
    entries = json.loads(inventory.read_text(encoding="utf-8"), object_pairs_hook=unique_entries)
except (OSError, ValueError, RecursionError):
    raise SystemExit(1) from None
if not isinstance(entries, dict) or not isinstance(entries.get("RavenEye.py"), str):
    raise SystemExit(1)
files, directories = [], []

def private_data(relative):
    # Older inventories included local files. A matching digest only proves
    # the file is unchanged, not that it was part of the distribution.
    name = relative.name.lower().rstrip("~")
    return (relative.parts[0].lower() in {"reports", "data", "output", ".raveneye_trash"}
            or name == ".env"
            or (name.startswith(".env.") and relative.parts != (".env.example",))
            or name.startswith(("raven_eye_config.json", "raveneye_audit_log.txt"))
            or name.endswith((".log", ".jsonl", ".db", ".sqlite", ".sqlite3"))
            or any(part in name for part in (".log.", ".jsonl.", ".db-", ".sqlite-", ".sqlite3-",
                                              ".db.", ".sqlite.", ".sqlite3.")))

for name, digest in entries.items():
    relative = Path(name)
    if (not relative.parts or relative.is_absolute() or ".." in relative.parts
            or relative.as_posix() != name or name.startswith(".raveneye-")):
        raise SystemExit(1)
    path = root / relative
    try:
        name.encode("utf-8")
        if path.resolve() != path or path.is_symlink():
            raise SystemExit(1)
    except (OSError, RuntimeError, ValueError):
        raise SystemExit(1)
    if digest is not None and (not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest)):
        raise SystemExit(1)
    if sys.argv[2] != "remove" or private_data(relative):
        continue
    if digest is None:
        directories.append(path)
    elif path.is_file() and path.stat().st_nlink == 1:
        with path.open("rb") as f:
            if hashlib.file_digest(f, "sha256").hexdigest() == digest:
                files.append(path)
# Complete validation before removing any file.
if sys.argv[2] != "remove":
    raise SystemExit(0)
for path in files:
    path.unlink()
for directory in sorted(directories, key=lambda p: len(p.parts), reverse=True):
    try:
        directory.rmdir()
    except OSError:
        pass  # A directory with user files must survive.
inventory.unlink()
if not any(path != marker for path in root.iterdir()):
    marker.unlink()
    root.rmdir()
PYTHON
  if [ -d "$LIB_DIR" ]; then notice retained "$LIB_DIR"; fi
}

remove_user_install() {
  TARGET_HOME=$(resolve_target_home)
  validate_absolute_path HOME "$TARGET_HOME"
  BIN_DIR=${RAVENEYE_BIN_DIR:-$TARGET_HOME/.local/bin}
  LIB_DIR=${RAVENEYE_LIB_DIR:-$TARGET_HOME/.local/share/raveneye}
  if is_termux_env; then
    BIN_DIR=${RAVENEYE_BIN_DIR:-$PREFIX/bin}
    LIB_DIR=${RAVENEYE_LIB_DIR:-$PREFIX/share/raveneye}
  fi
  validate_absolute_path 'RAVENEYE_BIN_DIR' "$BIN_DIR"
  validate_absolute_path 'RAVENEYE_LIB_DIR' "$LIB_DIR"
  case "$LIB_DIR" in
    /|"$TARGET_HOME"|"$TARGET_HOME/"|"${PREFIX:-/non-termux}"|"${PREFIX:-/non-termux}/")
      notice protected "$LIB_DIR" >&2
      return 1
      ;;
  esac
  [ ! -L "$BIN_DIR" ] || { notice link "$BIN_DIR" >&2; return 1; }
  [ ! -L "$LIB_DIR" ] || { notice link "$LIB_DIR" >&2; return 1; }

  launcher="$BIN_DIR/raven"
  sidecar="$BIN_DIR/raven.home"
  remove_launcher=0
  remove_library=0
  if [ -e "$launcher" ] || [ -L "$launcher" ]; then
    check_command_files "$launcher" "$LIB_DIR" || return 1
    remove_launcher=1
  fi
  if [ -d "$LIB_DIR" ]; then
    install_is_raveneye "$LIB_DIR" && process_inventory check || {
      notice unknown "$LIB_DIR" >&2
      return 1
    }
    remove_library=1
  elif [ -e "$LIB_DIR" ]; then
    notice unknown "$LIB_DIR" >&2
    return 1
  fi
  if [ -L "$sidecar" ]; then
    notice link "$sidecar" >&2
    return 1
  fi
  if [ "$remove_launcher" = 0 ] && [ "$remove_library" = 0 ]; then
    notice absent "$BIN_DIR" "$LIB_DIR"
    return 0
  fi
  notice plan
  [ "$remove_launcher" = 0 ] || notice launcher "$launcher"
  [ "$remove_library" = 0 ] || notice library "$LIB_DIR"
  if [ "$DRY_RUN" = 1 ]; then notice dry; return 0; fi
  if ! confirm "$(msg confirm_user)"; then
    notice cancel >&2
    return 1
  fi
  # The operator may have left the prompt open during another update.
  validate_absolute_path 'RAVENEYE_BIN_DIR' "$BIN_DIR" || return 1
  validate_absolute_path 'RAVENEYE_LIB_DIR' "$LIB_DIR" || return 1
  if [ "$remove_launcher" = 1 ]; then check_command_files "$launcher" "$LIB_DIR" || return 1; fi
  if [ "$remove_library" = 1 ]; then
    install_is_raveneye "$LIB_DIR" && process_inventory remove || {
      notice unknown "$LIB_DIR" >&2
      return 1
    }
  fi
  if [ "$remove_launcher" = 1 ]; then
    rm -f "$launcher"
    [ ! -f "$sidecar" ] || rm -f "$sidecar"
  fi
  notice removed
}

remove_system_wrapper() {
  SYSTEM_BIN_DIR=${RAVENEYE_SYSTEM_BIN_DIR:-/usr/local/bin}
  validate_absolute_path 'RAVENEYE_SYSTEM_BIN_DIR' "$SYSTEM_BIN_DIR"
  case "$SYSTEM_BIN_DIR" in /|"${HOME:-/non-home}"|"${PREFIX:-/non-termux}"|"${PREFIX:-/non-termux}/")
    notice protected "$SYSTEM_BIN_DIR" >&2
    return 1
    ;;
  esac
  [ ! -L "$SYSTEM_BIN_DIR" ] || { notice link "$SYSTEM_BIN_DIR" >&2; return 1; }
  wrapper="$SYSTEM_BIN_DIR/raven"
  sidecar="$SYSTEM_BIN_DIR/raven.home"
  if [ ! -e "$wrapper" ] && [ ! -L "$wrapper" ]; then
    notice absent_system "$SYSTEM_BIN_DIR"
    return 0
  fi
  expected_library=${RAVENEYE_LIB_DIR:-$(resolve_target_home)/.local/share/raveneye}
  check_command_files "$wrapper" "$expected_library" || return 1
  notice plan
  notice launcher "$wrapper"
  if [ "$DRY_RUN" = 1 ]; then notice dry; return 0; fi
  [ "$(id -u)" -eq 0 ] || { notice need_root >&2; return 1; }
  if ! confirm "$(msg confirm_system)"; then
    notice cancel >&2
    return 1
  fi
  validate_absolute_path 'RAVENEYE_SYSTEM_BIN_DIR' "$SYSTEM_BIN_DIR" || return 1
  check_command_files "$wrapper" "$expected_library" || return 1
  rm -f "$wrapper"
  [ ! -f "$sidecar" ] || rm -f "$sidecar"
  notice removed_system
}

detect_environment
case "$MODE" in
  user) remove_user_install ;;
  system) remove_system_wrapper ;;
  all)
    remove_user_install
    if [ "$(id -u)" -eq 0 ] || [ "$DRY_RUN" = 1 ]; then
      remove_system_wrapper
    else
      notice kept
    fi
    ;;
esac
