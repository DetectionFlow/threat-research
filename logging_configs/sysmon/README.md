# Sysmon for Linux — detection config

A server-oriented [Sysmon for Linux](https://github.com/microsoft/Sysmon-Linux) config plus a
one-command installer. Complements the [auditd ruleset](../auditd/); run both.

| File | Role |
|---|---|
| `sysmon-linux-config.xml` | The config (schema 4.90). Every match carries an ATT&CK `RuleName` (`technique_id=…,technique_name=…`). |
| `install.sh` | Adds Microsoft's package feed, installs `sysmonforlinux`, applies the config, verifies events flow. Re-run to update. |

## What it logs

| Event | Mode | Captures |
|---|---|---|
| 1 ProcessCreate | **All** (exclude list empty) | Full command line, parent command line, user, process/session GUIDs |
| 3 NetworkConnect | High-signal only | curl/wget, shells/awk/telnet (reverse shells), nc/socat, ssh/scp/sftp, scanners, binaries in `/tmp`/`/var/tmp`/`/dev/shm`, and outbound from web users *except* the web server/runtime's own app traffic. Loopback dropped. Python/Perl/Ruby/PHP are deliberately not included (too much legitimate app and agent traffic); their reverse shells still show in EID 1 command lines. |
| 9 RawAccessRead | All | Raw disk reads |
| 10 ProcessAccess | All | ptrace (rare on servers) |
| 11 FileCreate | Persistence + staging paths, **new files only** | cron, systemd, rc scripts/motd, anything under `.ssh/` (any user), shell rc files, `ld.so.preload`, sudoers, account files, PAM, kernel modules, script files (`.php`/`.jsp`/`.war`…) written **by a web user**, `/dev/shm`, `/var/tmp`, system binaries. dpkg/rpm excluded. |
| 23 FileDelete | Anti-forensics | `/var/log`, `*_history`, staging dirs. logrotate and journald excluded. |
| 5 ProcessTerminate | Off | — |

## Deploy

```bash
sudo ./install.sh                         # install or update
sudo ./install.sh --web-user siteapp      # add a web-service account (www-data/apache/nginx/tomcat built in)
```

Supported by the installer: Ubuntu, Debian, RHEL/Rocky/Alma/Oracle, Fedora, SLES. Needs network
access to `packages.microsoft.com`. Ubuntu 26.04, RHEL 10 and Debian 13 need sysmonforlinux
**≥ 1.5.2**.

The config is copied to `/etc/sysmon/sysmon-linux-config.xml`. Events go to syslog with ident
`sysmon` (`journalctl -t sysmon`, `/var/log/syslog` or `/var/log/messages`). View them readably
with `/opt/sysmon/sysmonLogView`.

## Requirements and notes

- **BTF kernel recommended.** Sysmon's eBPF probes read kernel structures; with BTF
  (`/sys/kernel/btf/vmlinux`) offsets are exact and survive kernel updates. Ubuntu ≥ 20.10,
  RHEL ≥ 8.2 and current cloud kernels have it. The installer warns if it's missing.
- **rsyslog message size.** Long command lines can exceed rsyslog's 8 KB default. Add
  `global(maxMessageSize="64k")` at the top of `/etc/rsyslog.conf` (before any input module).
- **Tuning.** After a week, add trusted noisy agents to the ProcessCreate exclude block by exact
  `Image`/`ParentImage` path. Never exclude shells, interpreters, curl/wget or ssh.
- **FileCreate is new-file only.** Appending to, truncating or `cp`-ing over an *existing* file
  is not logged (tested: `echo >> ~/.ssh/authorized_keys`, `echo > ~/.bashrc`). `sed -i` and
  editors are caught where the rule covers the whole directory (e.g. `.ssh/`), because they
  create a temp file there. Command lines in EID 1 catch `bash -c "echo … >> …"`, `tee -a`, etc.;
  an interactive shell redirect is only visible to auditd `-w path -p wa` watches.
- **RHEL patching.** dnf is Python and writes files in-process, so it can't be excluded by image;
  expect a one-off FileCreate burst (systemd units, `/usr/bin`, PAM) per update.
- **Gaps auditd covers.** Sysmon has no file read events (e.g. reads of `/etc/shadow` or SSH
  private keys), no syscall coverage (`memfd_create`, `setuid`, `bpf`), and no immutable mode —
  root can stop it. Alert on Event 4 (service state) and on missing heartbeat.

## Tested

Ubuntu 24.04 (aarch64, kernel 7.0, BTF), sysmonforlinux 1.5.3, systemd container: install and
update paths, `--web-user`, and every rule with positive **and** negative cases. Logged: curl, nc,
bash `/dev/tcp`, web-user python outbound, web-user `.php` drop, `.ssh/` create and `sed -i`,
`/dev/shm` create/delete, `/var/log` delete, ptrace (EID 10), raw device read (EID 9). Not logged,
as intended: root python outbound, web-user php-fpm outbound, loopback, root `.php` deploy,
`/dev/shm/sem.*`.
