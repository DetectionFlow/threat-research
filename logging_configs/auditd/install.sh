#!/usr/bin/env bash
# Install a layered auditd ruleset: the Neo23x0 best-practice baseline (fetched from upstream,
# pinned and checksum-verified — never vendored here) with the DetectionFlow web-service overlay
# on top. Re-run to update. Must run as root; re-execs itself with sudo if needed.
#
#   sudo ./install.sh [--php-fpm-user NAME]
#
# --php-fpm-user NAME  Tag a DEDICATED php-fpm pool user's activity too. Stock php-fpm runs as
#                      www-data/apache (uids 33/48, already covered), so omit this unless a pool
#                      is isolated under its own account.
set -euo pipefail

fpm_user=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --php-fpm-user) [[ -n "${2:-}" ]] || { echo "--php-fpm-user needs a name" >&2; exit 2; }
                    fpm_user="$2"; shift 2 ;;
    --php-fpm-user=*) fpm_user="${1#*=}"; shift ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

[[ ${EUID:-$(id -u)} -eq 0 ]] || exec sudo -- "$0" ${fpm_user:+--php-fpm-user "$fpm_user"}

# --- Pin the upstream base ------------------------------------------------------------------
# Bump both together: set REF to a commit from https://github.com/Neo23x0/auditd and update the
# hash to `curl -fsSL <raw-url-at-that-ref> | sha256sum`.
NEO23X0_REF="6111069472c26c4120002933b67cef9855dfbad5"
NEO23X0_SHA256="922b43e7b7c4ce386749a0e63c3a228a13854277de2ef092eddb536a8fa4142e"
NEO23X0_URL="https://raw.githubusercontent.com/Neo23x0/auditd/${NEO23X0_REF}/audit.rules"

here="$(cd "$(dirname "$0")" && pwd)"
rd=/etc/audit/rules.d
install -d -m0750 "$rd"

# --- Base: fetch upstream, verify, strip its control block (our 10- owns control) -----------
tmp="$(mktemp)"; trap 'rm -f "$tmp"' EXIT
echo "Fetching Neo23x0 base @ ${NEO23X0_REF}"
curl -fsSL "$NEO23X0_URL" -o "$tmp"
echo "${NEO23X0_SHA256}  ${tmp}" | sha256sum -c - >/dev/null \
  || { echo "ERROR: Neo23x0 checksum mismatch — refusing to install. Verify the pin." >&2; exit 1; }
{
  echo "## Neo23x0/auditd @ ${NEO23X0_REF} — fetched by install.sh, DO NOT EDIT (re-run to update)."
  echo "## Source: https://github.com/Neo23x0/auditd   Control block stripped (see 10-*.rules)."
  sed '/^-D$/d; /^-b /d; /^-f /d; /^-i$/d' "$tmp"
} > "$rd/50-neo23x0.rules"

# --- DetectionFlow overlay + control -------------------------------------------------------
install -m0640 "$here/10-detectionflow-control.rules" "$rd/10-detectionflow-control.rules"
# A DEDICATED php-fpm pool user is optional (--php-fpm-user). Stock php-fpm runs as www-data/apache
# (uids 33/48, already covered). The placeholder lines are dropped when no such user is given or
# found — the installer never defaults to 0 (root), which would mis-tag root execs as web activity.
if [[ -n "$fpm_user" ]] && uid="$(id -u "$fpm_user" 2>/dev/null)"; then
  echo "Tagging dedicated php-fpm pool user '$fpm_user' (uid $uid)"
  sed "s/@PHP_FPM_UID@/${uid}/g" "$here/20-detectionflow.rules" > "$rd/20-detectionflow.rules"
else
  [[ -n "$fpm_user" ]] && echo "WARNING: --php-fpm-user '$fpm_user' not found; installing without its rules" >&2
  grep -v '@PHP_FPM_UID@' "$here/20-detectionflow.rules" > "$rd/20-detectionflow.rules"
fi
chmod 0640 "$rd"/10-detectionflow-control.rules "$rd"/20-detectionflow.rules "$rd"/50-neo23x0.rules

# --- Load ----------------------------------------------------------------------------------
augenrules --load
echo "Loaded $(auditctl -l | wc -l) rules."
