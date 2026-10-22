#!/usr/bin/env bash
# Install (or update) Sysmon for Linux with the DetectionFlow config. Adds Microsoft's package
# feed if needed, installs sysmonforlinux, then applies sysmon-linux-config.xml. Re-run to update
# the config. Must run as root; re-execs itself with sudo if needed.
#
#   sudo ./install.sh [--web-user NAME]...
#
# --web-user NAME  Also treat NAME as a web-service account for the "Web User Outbound" rule
#                  (www-data, apache, nginx and tomcat are already covered). Repeatable.
set -euo pipefail

web_users=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --web-user) [[ -n "${2:-}" ]] || { echo "--web-user needs a name" >&2; exit 2; }
                web_users+=("$2"); shift 2 ;;
    --web-user=*) web_users+=("${1#*=}"); shift ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  args=(); for u in "${web_users[@]+"${web_users[@]}"}"; do args+=(--web-user "$u"); done
  exec sudo -- "$0" "${args[@]+"${args[@]}"}"
fi

here="$(cd "$(dirname "$0")" && pwd)"
config_src="$here/sysmon-linux-config.xml"
config_dst=/etc/sysmon/sysmon-linux-config.xml
[[ -r "$config_src" ]] || { echo "ERROR: $config_src not found" >&2; exit 1; }

# --- Preflight: eBPF needs BTF for reliable kernel offsets ---------------------------------
if [[ -e /sys/kernel/btf/vmlinux ]]; then
  echo "Kernel $(uname -r): BTF present"
else
  echo "WARNING: kernel $(uname -r) has no BTF (/sys/kernel/btf/vmlinux). Sysmon will try offset" >&2
  echo "         autodiscovery; if it fails, see /opt/sysinternals/getOffsets or use /BTF <file>." >&2
fi

# --- Package feed + install ----------------------------------------------------------------
# shellcheck source=/dev/null
. /etc/os-release
major="${VERSION_ID%%.*}"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT

if ! command -v sysmon >/dev/null 2>&1; then
  case "$ID" in
    ubuntu|debian)
      ver="$VERSION_ID"; [[ "$ID" == debian ]] && ver="$major"
      echo "Adding Microsoft package feed for $ID $ver"
      curl -fsSL "https://packages.microsoft.com/config/$ID/$ver/packages-microsoft-prod.deb" \
        -o "$tmp/packages-microsoft-prod.deb"
      dpkg -i "$tmp/packages-microsoft-prod.deb"
      apt-get update -q
      DEBIAN_FRONTEND=noninteractive apt-get install -y sysmonforlinux ;;
    rhel|rocky|almalinux|ol|centos)
      echo "Adding Microsoft package feed for RHEL $major"
      rpm -q packages-microsoft-prod >/dev/null 2>&1 \
        || rpm -Uvh "https://packages.microsoft.com/config/rhel/$major/packages-microsoft-prod.rpm"
      dnf install -y sysmonforlinux ;;
    fedora)
      rpm -q packages-microsoft-prod >/dev/null 2>&1 \
        || rpm -Uvh "https://packages.microsoft.com/config/fedora/$major/packages-microsoft-prod.rpm"
      dnf install -y sysmonforlinux ;;
    sles)
      rpm -q packages-microsoft-prod >/dev/null 2>&1 \
        || rpm -Uvh "https://packages.microsoft.com/config/sles/$major/packages-microsoft-prod.rpm"
      zypper --non-interactive install sysmonforlinux ;;
    *)
      echo "ERROR: unsupported distro '$ID'. Install sysmonforlinux manually, then re-run." >&2
      exit 1 ;;
  esac
fi

# Ubuntu 26.04 / RHEL 10 / Debian 13 need >= 1.5.2.
pkg_ver="$( (dpkg-query -W -f='${Version}' sysmonforlinux || rpm -q --qf '%{VERSION}' sysmonforlinux) 2>/dev/null || true)"
echo "sysmonforlinux ${pkg_ver:-unknown}"

# --- Config: add any extra web users, then install or update -------------------------------
install -d -m0750 /etc/sysmon
cp "$config_src" "$tmp/config.xml"
for u in "${web_users[@]+"${web_users[@]}"}"; do
  [[ "$u" =~ ^[a-z_][a-z0-9_-]*\$?$ ]] || { echo "ERROR: invalid user name '$u'" >&2; exit 2; }
  id "$u" >/dev/null 2>&1 || echo "WARNING: --web-user '$u' does not exist on this host (added anyway)" >&2
  sed -i "s|<User condition=\"is any\">www-data;apache;nginx;tomcat|&;$u|g" "$tmp/config.xml"
done
install -m0640 "$tmp/config.xml" "$config_dst"

if systemctl is-active --quiet sysmon; then
  echo "Updating running Sysmon config"
  sysmon -c "$config_dst"
else
  echo "Installing Sysmon service"
  sysmon -accepteula -i "$config_dst"
fi

# --- Verify --------------------------------------------------------------------------------
systemctl is-active --quiet sysmon || { echo "ERROR: sysmon service is not running" >&2; \
  journalctl -u sysmon -n 20 --no-pager >&2; exit 1; }
# eBPF probes take a few seconds to attach on first start; poll for a ProcessCreate.
seen=0
for _ in $(seq 10); do
  /bin/true
  sleep 2
  # No 'grep -q': it exits early, SIGPIPEs journalctl, and pipefail turns a match into a failure.
  if journalctl -t sysmon --since "-1min" --no-pager 2>/dev/null | grep '<EventID>1</EventID>' >/dev/null; then
    seen=1; break
  fi
done
if [[ $seen -eq 1 ]]; then
  echo "OK: Sysmon is running and logging (journalctl -t sysmon; /var/log/syslog or /var/log/messages)."
else
  echo "WARNING: Sysmon is running but no ProcessCreate seen in the last minute. Check: journalctl -t sysmon" >&2
fi

# Long command lines can exceed rsyslog's 8k default and get truncated before reaching the SIEM.
if [[ -f /etc/rsyslog.conf ]] && ! grep -rqsi 'maxMessageSize' /etc/rsyslog.conf /etc/rsyslog.d/; then
  echo "NOTE: consider adding global(maxMessageSize=\"64k\") at the TOP of /etc/rsyslog.conf." >&2
fi
