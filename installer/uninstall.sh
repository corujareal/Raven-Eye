#!/usr/bin/env sh
# RavenEye — remove only an installation identified as RavenEye.
set -eu

usage() {
  cat <<'EOF'
Uso: sh installer/uninstall.sh [opções]

Opções:
  (nenhuma)          Remove a instalação de usuário identificada como RavenEye.
  --system-wrapper    Remove o wrapper RavenEye em /usr/local/bin (requer root).
  --all               Remove a instalação de usuário e, com root, o wrapper global.
  --dry-run           Mostra ações sem remover arquivos ou pedir confirmação.
  Dados de usuário, arquivos desconhecidos e instalações sem inventário
  bloqueiam a remoção automática. Não há opção de apagar dados.
  -y, --yes           Não pede confirmação.
  -h, --help          Mostra esta ajuda.

Variáveis de ambiente:
  RAVENEYE_BIN_DIR, RAVENEYE_LIB_DIR, RAVENEYE_SYSTEM_BIN_DIR
      Mesmas variáveis aceitas por install.sh, para destinos customizados.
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
    *) echo "Opção desconhecida: $arg" >&2; usage >&2; exit 2 ;;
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
  manager='não detectado'
  if is_termux_env && command -v pkg >/dev/null 2>&1; then manager='pkg (Termux)'; else
    for candidate in apt-get dnf yum pacman zypper apk brew pkg; do
      if command -v "$candidate" >/dev/null 2>&1; then manager=$candidate; break; fi
    done
  fi
  if [ "$(id -u)" -eq 0 ]; then privilege=root; else privilege=sem-root; fi
  printf 'Ambiente: %s\nPrivilégio: %s\nGerenciador detectado: %s\n' "$distro" "$privilege" "$manager"
}

# Refuse ambiguous destination paths containing a symlink at any level.
# This is a conservative check, not protection against concurrent path changes.
reject_link_components() (
  checked_path=$1
  while [ "$checked_path" != "/" ] && [ -n "$checked_path" ]; do
    if [ -L "$checked_path" ]; then
      echo "Componente do caminho é link simbólico; operação bloqueada: $checked_path" >&2
      return 1
    fi
    checked_path=${checked_path%/*}
  done
  return 0
)

# Reject aliases and special files in managed trees before mutation.
reject_unsafe_tree() (
  tree_path=$1
  [ -e "$tree_path" ] || [ -L "$tree_path" ] || return 0
  unsafe=$(find "$tree_path" \( -type l -o -type f -links +1 -o ! -type f ! -type d \) -print -quit) || return 1
  if [ -n "$unsafe" ]; then
    echo "Link ou arquivo especial no destino; operação bloqueada: $unsafe" >&2
    return 1
  fi
)

# CPython can generate bytecode after the inventory was published.
# Accept only cache directories below inventoried code/dependency parents
# and regular cache files derived from existing inventoried .py sources.
# All callers must first reject symlinks, hard links and special files.
check_inventory_entries() (
  directory=$1
  inventory=$2
  entries=$3
  unknown=$(printf '%s\n' "$entries" | awk 'NR==FNR {known[$0]=1; next} !($0 in known)' "$inventory" -) || return 1
  [ -n "$unknown" ] || return 0
  while IFS= read -r entry; do
    case "$entry" in
      ./raveneye/*|./raveneye_pkg/*|./_vendor/*) ;;
      *) echo "Arquivo fora do inventário; preserve antes de continuar: $entry" >&2; return 1 ;;
    esac
    case "$entry" in
      */__pycache__)
        parent=${entry%/__pycache__}
        if [ -d "$directory/$entry" ] &&
           grep -Fx -- "$parent" "$inventory" >/dev/null; then continue; fi
        ;;
      */__pycache__/*.pyc)
        cache_dir=${entry%/*}
        parent=${cache_dir%/__pycache__}
        filename=${entry##*/}
        module=$(printf '%s\n' "$filename" | sed -n 's/^\([A-Za-z0-9_][A-Za-z0-9_]*\)\.cpython-[0-9][0-9]*\(\.opt-[0-9][0-9]*\)\{0,1\}\.pyc$/\1.py/p')
        if [ -n "$module" ] && [ -f "$directory/$entry" ] &&
           [ -f "$directory/$parent/$module" ] &&
           grep -Fx -- "$parent" "$inventory" >/dev/null &&
           grep -Fx -- "$parent/$module" "$inventory" >/dev/null; then continue; fi
        ;;
    esac
    echo "Arquivo fora do inventário; preserve antes de continuar: $entry" >&2
    return 1
  done <<EOF
$unknown
EOF
)

# A newline-delimited inventory must not contain ambiguous filenames.
reject_newline_paths() (
  bad_name=$(find "$1" -name '*
*' -print -quit) || return 1
  [ -z "$bad_name" ] || return 1
)

validate_absolute_path() {
  label=$1
  candidate=$2
  case "$candidate" in
    /*) ;;
    *) echo "$label precisa ser absoluto: $candidate" >&2; return 1 ;;
  esac
  case "$candidate" in *//*|?*/)
    echo "Caminho ambíguo: barras duplicadas ou barra final não são permitidas." >&2
    return 1
    ;;
  esac
  case "$candidate" in */../*|*/..|*/./*|*/.)
    echo "$label não pode conter componentes '.' ou '..': $candidate" >&2
    return 1
    ;;
  esac
  case "$candidate" in *'
'*) echo "$label não pode conter quebra de linha." >&2; return 1 ;; esac
  reject_link_components "$candidate"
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

launcher_is_raveneye() {
  candidate=$1
  [ -f "$candidate" ] && [ ! -L "$candidate" ] || return 1
  grep -F 'RAVENEYE_LAUNCHER=1' "$candidate" >/dev/null 2>&1 ||
    grep -F 'RAVENEYE_HOME=' "$candidate" >/dev/null 2>&1
}

install_is_raveneye() {
  directory=$1
  [ -d "$directory" ] && [ ! -L "$directory" ] || return 1
  if [ -f "$directory/.raveneye-install" ] && [ ! -L "$directory/.raveneye-install" ]; then
    grep -F 'RavenEye' "$directory/.raveneye-install" >/dev/null 2>&1 && return 0
  fi
  [ -f "$directory/RavenEye.py" ] && [ -f "$directory/raveneye_pkg/constants.py" ]
}

confirm() {
  [ "$DRY_RUN" = 1 ] && return 0
  [ "$ASSUME_YES" = 1 ] && return 0
  printf '%s [y/N] ' "$1"
  read -r reply || reply=
  case "$reply" in [yY]|[yY][eE][sS]) return 0 ;; *) return 1 ;; esac
}

# Check ordinary directory permissions before any removal. This is not a
# guarantee against ACL/sticky-bit/mount changes or concurrent mutations.
check_writable_directory() {
  if [ ! -w "$1" ] || [ ! -x "$1" ]; then
    echo "Permissões insuficientes para remover arquivos em: $1" >&2
    return 1
  fi
}

check_removal_permissions() (
  check_writable_directory "$(dirname "$1")" || return 1
  find "$1" -type d -exec sh -c '
    for directory do
      if [ ! -w "$directory" ] || [ ! -x "$directory" ]; then
        printf "Permissões insuficientes para remover arquivos em: %s\n" "$directory" >&2
        exit 1
      fi
    done
  ' sh {} + || return 1
)

# Do not silently erase runtime data if it was saved inside the code tree.
# The user can move the named paths to a trusted backup and retry.
check_removal_data() (
  removal_dir=$1
  if [ -e "$removal_dir/.raveneye-install.lock" ] || [ -L "$removal_dir/.raveneye-install.lock" ]; then
    echo "Instalação em andamento ou lock existente; remoção bloqueada." >&2
    return 1
  fi
  for runtime_path in "$removal_dir"/.env "$removal_dir"/raven_eye_config.json \
      "$removal_dir"/reports "$removal_dir"/output "$removal_dir"/data \
      "$removal_dir"/.raveneye_trash "$removal_dir"/*.db "$removal_dir"/*.db-* \
      "$removal_dir"/*.sqlite "$removal_dir"/*.sqlite-* "$removal_dir"/*.sqlite3 "$removal_dir"/*.sqlite3-* \
      "$removal_dir"/*.log "$removal_dir"/*.log.* "$removal_dir"/raveneye_audit_log.txt \
      "$removal_dir"/RavenEye_dorks_*.txt "$removal_dir"/RavenEye_dorks_resultados_*.txt; do
    if [ -e "$runtime_path" ] || [ -L "$runtime_path" ]; then
      echo "Dados de usuário encontrados; remoção bloqueada. Preserve antes: $runtime_path" >&2
      return 1
    fi
  done
  # Unknown root entries may be user data even if the marker is valid.
  for root_entry in "$removal_dir"/* "$removal_dir"/.[!.]* "$removal_dir"/..?*; do
    [ -e "$root_entry" ] || [ -L "$root_entry" ] || continue
    case "${root_entry##*/}" in
      .raveneye-install|.raveneye-file-list|.env.example|.github|.gitignore|.gitleaksignore|MIGRATION.md|README.md|CHANGELOG.md|SECURITY.md|RavenEye.py|assets|benchmarks|deploy|docs|examples|installer|native|pyproject.toml|raveneye|raveneye_pkg|scripts|tests|_vendor|.playwright-browsers) ;;
      *) echo "Dados de usuário encontrados ou arquivo não identificado; remoção bloqueada: $root_entry" >&2; return 1 ;;
    esac
  done
  nested_data=$(find "$removal_dir" \( -name .env -o -name raven_eye_config.json -o -name '*.db' -o -name '*.db-*' -o -name '*.sqlite' -o -name '*.sqlite-*' -o -name '*.sqlite3' -o -name '*.sqlite3-*' -o -name '*.log' -o -name '*.log.*' -o -name .raveneye_trash -o -name 'RavenEye_dorks_*.txt' -o -name 'RavenEye_dorks_resultados_*.txt' -o -name raveneye_audit_log.txt \) -print -quit) || return 1
  if [ -n "$nested_data" ]; then
    echo "Dados de usuário encontrados; remoção bloqueada. Preserve antes: $nested_data" >&2
    return 1
  fi
  reject_unsafe_tree "$removal_dir" || return 1
  reject_newline_paths "$removal_dir" || return 1
  inventory="$removal_dir/.raveneye-file-list"
  if [ ! -f "$inventory" ] || [ ! -s "$inventory" ]; then
    echo "Instalação sem inventário; remoção automática bloqueada. Preserve os dados e revise o diretório manualmente." >&2
    return 1
  fi
  current_entries=$(cd "$removal_dir" && find . -mindepth 1 -print) || return 1
  check_inventory_entries "$removal_dir" "$inventory" "$current_entries" || return 1
  check_removal_permissions "$removal_dir" || return 1
  return 0
)

remove_user_install() {
  TARGET_HOME=$(resolve_target_home)
  validate_absolute_path 'HOME do usuário' "$TARGET_HOME"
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
      echo "RAVENEYE_LIB_DIR aponta para um diretório protegido: $LIB_DIR" >&2
      return 1
      ;;
  esac
  [ ! -L "$BIN_DIR" ] || { echo "Diretório de binários é link simbólico; nada será removido: $BIN_DIR" >&2; return 1; }
  [ ! -L "$LIB_DIR" ] || { echo "Diretório de instalação é link simbólico; nada será removido: $LIB_DIR" >&2; return 1; }

  case "$BIN_DIR" in /|"$TARGET_HOME"|"${PREFIX:-/non-termux}") echo "Diretório de binários protegido." >&2; return 1 ;; esac
  case "$BIN_DIR/" in "$LIB_DIR/"*) echo "Destinos sobrepostos." >&2; return 1 ;; esac
  case "$LIB_DIR/" in "$BIN_DIR/"*) echo "Destinos sobrepostos." >&2; return 1 ;; esac
  launcher="$BIN_DIR/raven"
  sidecar="$BIN_DIR/raven.home"
  remove_launcher=0
  remove_library=0
  if [ -e "$launcher" ] || [ -L "$launcher" ]; then
    if launcher_is_raveneye "$launcher"; then
      remove_launcher=1
    else
      echo "O comando existente não foi identificado como RavenEye e será preservado: $launcher" >&2
      return 1
    fi
  fi
  if [ -d "$LIB_DIR" ]; then
    install_is_raveneye "$LIB_DIR" || {
      echo "O destino existe, mas não foi identificado como instalação RavenEye; nada será removido: $LIB_DIR" >&2
      return 1
    }
    check_removal_data "$LIB_DIR" || return 1
    remove_library=1
  elif [ -e "$LIB_DIR" ]; then
    echo "O destino não é um diretório RavenEye seguro; nada será removido: $LIB_DIR" >&2
    return 1
  fi
  reject_unsafe_tree "$launcher" || return 1
  reject_unsafe_tree "$sidecar" || return 1
  if [ -e "$sidecar" ] && [ ! -f "$sidecar" ]; then
    echo "Arquivo lateral não regular; remoção bloqueada." >&2; return 1
  fi
  if [ -L "$sidecar" ]; then
    echo "O arquivo lateral do launcher é link simbólico; nada será removido: $sidecar" >&2
    return 1
  fi
  if [ -f "$sidecar" ] && [ "$remove_launcher" = 1 ]; then
    sidecar_home=$(cat "$sidecar")
    [ "$sidecar_home" = "$LIB_DIR" ] || {
      echo "O launcher aponta para outra instalação; o arquivo lateral será preservado: $sidecar" >&2
      return 1
    }
  fi
  if [ "$remove_launcher" = 0 ] && [ "$remove_library" = 0 ]; then
    echo "Nenhuma instalação RavenEye encontrada em $BIN_DIR / $LIB_DIR."
    return 0
  fi
  if [ "$remove_launcher" = 1 ]; then
    check_writable_directory "$BIN_DIR" || return 1
  fi
  echo "Ações de remoção:"
  [ "$remove_launcher" = 0 ] || echo "  remover $launcher e o arquivo lateral RavenEye correspondente"
  [ "$remove_library" = 0 ] || echo "  remover $LIB_DIR (código e dependências da instalação)"
  if [ "$DRY_RUN" = 1 ]; then echo "Dry-run: nenhum arquivo foi alterado."; return 0; fi
  if ! confirm "Confirmar remoção da instalação RavenEye de usuário?"; then
    echo "Cancelado." >&2
    return 1
  fi
  # Recheck after the interactive prompt before any removal.
  if [ "$remove_library" = 1 ]; then
    reject_link_components "$LIB_DIR" || return 1
    check_removal_data "$LIB_DIR" || return 1
  fi
  reject_link_components "$BIN_DIR" || return 1
  reject_unsafe_tree "$launcher" || return 1
  reject_unsafe_tree "$sidecar" || return 1
  if [ "$remove_launcher" = 1 ]; then
    check_writable_directory "$BIN_DIR" || return 1
  fi
  # Keep the launcher and its sidecar if library removal fails. A recursive
  # removal can still partially succeed; never report it as an atomic operation.
  if [ "$remove_library" = 1 ]; then
    if ! rm -rf "$LIB_DIR"; then
      echo "Remoção da biblioteca incompleta; launcher preservado. Revise o estado restante antes de tentar novamente." >&2
      return 1
    fi
  fi
  if [ "$remove_launcher" = 1 ]; then
    rm -f "$launcher"
    [ ! -f "$sidecar" ] || rm -f "$sidecar"
  fi
  echo "Instalação de usuário removida."
}

remove_system_wrapper() {
  SYSTEM_BIN_DIR=${RAVENEYE_SYSTEM_BIN_DIR:-/usr/local/bin}
  validate_absolute_path 'RAVENEYE_SYSTEM_BIN_DIR' "$SYSTEM_BIN_DIR"
  case "$SYSTEM_BIN_DIR" in /|"${HOME:-/non-home}"|"${PREFIX:-/non-termux}"|"${PREFIX:-/non-termux}/")
    echo "RAVENEYE_SYSTEM_BIN_DIR aponta para um diretório protegido: $SYSTEM_BIN_DIR" >&2
    return 1
    ;;
  esac
  [ ! -L "$SYSTEM_BIN_DIR" ] || { echo "Diretório global de comandos é link simbólico; nada será removido: $SYSTEM_BIN_DIR" >&2; return 1; }
  wrapper="$SYSTEM_BIN_DIR/raven"
  sidecar="$SYSTEM_BIN_DIR/raven.home"
  if [ ! -e "$wrapper" ] && [ ! -L "$wrapper" ]; then
    echo "Nenhum wrapper de sistema encontrado em $SYSTEM_BIN_DIR."
    return 0
  fi
  launcher_is_raveneye "$wrapper" || {
    echo "O comando de sistema não foi identificado como RavenEye e será preservado: $wrapper" >&2
    return 1
  }
  reject_unsafe_tree "$wrapper" || return 1
  reject_unsafe_tree "$sidecar" || return 1
  if [ -e "$sidecar" ] && [ ! -f "$sidecar" ]; then return 1; fi
  [ ! -L "$sidecar" ] || { echo "O arquivo lateral do wrapper é link simbólico; nada será removido: $sidecar" >&2; return 1; }
  if [ "$MODE" = all ] && [ -f "$sidecar" ] && [ "$(cat "$sidecar")" != "$LIB_DIR" ]; then
    echo "Wrapper global aponta para outra instalação; preservado." >&2; return 1
  fi
  printf 'Ações de remoção:\n  remover %s e o arquivo lateral correspondente\n' "$wrapper"
  if [ "$DRY_RUN" = 1 ]; then echo "Dry-run: nenhum arquivo foi alterado."; return 0; fi
  [ "$(id -u)" -eq 0 ] || { echo "Remoção do wrapper de sistema requer root." >&2; return 1; }
  if ! confirm "Confirmar remoção do wrapper global?"; then
    echo "Cancelado." >&2
    return 1
  fi
  reject_link_components "$SYSTEM_BIN_DIR" || return 1
  reject_unsafe_tree "$wrapper" || return 1
  reject_unsafe_tree "$sidecar" || return 1
  rm -f "$wrapper"
  [ ! -f "$sidecar" ] || rm -f "$sidecar"
  echo "Wrapper de sistema removido."
}

detect_environment
case "$MODE" in
  user) remove_user_install ;;
  system) remove_system_wrapper ;;
  all)
    if [ "$DRY_RUN" != 1 ] && [ "$(id -u)" -eq 0 ]; then
      # Refuse known conflicts in either destination before removing either.
      (DRY_RUN=1; remove_user_install && remove_system_wrapper) || exit 1
    fi
    remove_user_install
    if [ "$(id -u)" -eq 0 ] || [ "$DRY_RUN" = 1 ]; then
      remove_system_wrapper
    else
      echo "Wrapper de sistema preservado: requer root para remover."
    fi
    ;;
esac
