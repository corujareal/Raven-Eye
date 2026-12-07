#!/usr/bin/env bash
# Run repository tests without external networking or inherited credentials.
# Requires a Linux CI runner with sudo, unshare, iproute2 and util-linux.
set -euo pipefail
umask 077
mode=${1:?expected pytest or benchmark}
shift
case "$mode" in pytest) module=pytest ;; benchmark) module=scripts.benchmark_terminal ;; *) exit 2 ;; esac
python_bin=$(command -v python)
workspace=$(mktemp -d "${RUNNER_TEMP:-/tmp}/raveneye-offline.XXXXXX")
trap 'rm -rf -- "$workspace"' EXIT
mkdir "$workspace/source" "$workspace/home" "$workspace/tmp"
git archive HEAD | tar -xf - -C "$workspace/source"
# Do not fall back to execution outside the network namespace on failure.
sudo unshare --net -- /bin/bash -ceu '
    ip link set lo up
    cd "$1"
    uid=$2; gid=$3; home=$4; tmp=$5; runtime_path=$6; python_bin=$7; module=$8
    shift 8
    exec setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs -- \
        env -i HOME="$home" TMPDIR="$tmp" PATH="$runtime_path" LANG=C.UTF-8 \
        PYTHONNOUSERSITE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 \
        "$python_bin" -m "$module" "$@"
' offline "$workspace/source" "$(id -u)" "$(id -g)" "$workspace/home" "$workspace/tmp" "$PATH" "$python_bin" "$module" "$@"
