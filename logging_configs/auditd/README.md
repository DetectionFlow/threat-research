# auditd rules — layered config

A production-oriented auditd ruleset: the Neo23x0 best-practice baseline with a DetectionFlow
overlay for web-service accounts on top. Files install into `/etc/audit/rules.d/` and load in
filename order; auditd matches **first-match**, so order is deliberate.

The Neo23x0 base is **not vendored here**. `install.sh` fetches it from the upstream repo at a
pinned commit and verifies its SHA-256, so this repo holds only DetectionFlow's own rules while
still giving a one-command install of both layers.

| File | Source | Role |
|---|---|---|
| `10-detectionflow-control.rules` | DetectionFlow | Control only: `-D`, `-b 8192`, `-f 1`, `-i`, backlog. No `-e 2` (rules stay editable). |
| `20-detectionflow.rules` | **DetectionFlow** | Web-service overlay. Sorts first, so activity by the web users wins first-match and gets our `web_*` keys. Self-contained. |
| `install.sh` | DetectionFlow | Fetches the Neo23x0 base (pinned + checksummed), strips its control block, installs it as `50-neo23x0.rules`, then installs the two files above and loads everything. |
| `50-neo23x0.rules` | [Neo23x0/auditd](https://github.com/Neo23x0/auditd) (Nextron Systems) | **Not in this repo** — written to `/etc/audit/rules.d/` by `install.sh` at install time. ~127-rule host baseline; owns everything the overlay doesn't. |

## Why the overlay exists

Neo23x0 scopes most rules to `auid>=1000 -F auid!=unset` (attributable human activity), so it
would miss a compromised web daemon, which runs with `auid=unset`. The overlay re-captures that
activity under dedicated keys via first-match.

| Overlay key | Fires on |
|---|---|
| `web_exec` | Any program started by a web user |
| `web_connect` | IPv4/IPv6 `connect()` by a web user (incl. failed/interrupted) |
| `web_privesc` | Successful setuid/setgid-family calls by a web user |
| `webroot_write` | Writes under `/var/www` (**commented out by default**, see below) |
| `webserver_config` | Changes to Apache, nginx or PHP config |

Web service-account uids covered: `33` (www-data, Debian/Ubuntu), `48` (apache, RHEL/CentOS/Fedora),
plus an optional dedicated php-fpm pool user (see `--php-fpm-user` below).

`webroot_write` is noisy: any CMS upload or cache directory under `/var/www` written by the web
user fires it, so it ships commented out in `20-detectionflow.rules`. Uncomment it on static or
deploy-only webroots, or narrow `dir=` to paths the app should never write to.

## Deploy

```bash
sudo ./install.sh        # fetches + verifies the Neo23x0 base, installs the overlay, loads all
```

`install.sh` needs network access to reach GitHub, plus `curl`, `sha256sum`, and `auditd`. It
aborts if the fetched base fails the checksum.

Stock php-fpm runs as `www-data`/`apache` (uids 33/48, already covered). If your host isolates a
pool under a **dedicated** user, name it so its activity is tagged too:

```bash
sudo ./install.sh --php-fpm-user siteapp
```

If the flag is omitted or the account doesn't exist, those rules are dropped — the installer never
falls back to uid 0 (root).

Expect some `Old style watch rules are slower` warnings (Neo23x0 uses `-w` watch syntax) and a few
`No such file or directory` errors for rules targeting subsystems the host lacks (docker, EDR
agents, dropbear, etc.) and for the other distro family's web server and PHP config paths. The `-i` flag skips those and the load still completes — the final
`Loaded N rules.` line is the one that matters.

Air-gapped host? Fetch and verify `audit.rules` on a connected box, copy it over, strip its
control block (`-D`/`-b`/`-f`/`-i`) into `/etc/audit/rules.d/50-neo23x0.rules`, then install the
`10-`/`20-` files and `augenrules --load`.

**Immutable mode.** The ruleset ships without `-e 2` so rules stay editable at runtime. In
production, lock them once tuned by adding a file that sorts last, e.g.
`echo '-e 2' > /etc/audit/rules.d/99-finalize.rules` before `augenrules --load`. Rule changes then
need a reboot.

## Pinning / updating the base

`install.sh` pins the Neo23x0 commit (`NEO23X0_REF`) and its SHA-256 (`NEO23X0_SHA256`). To move
to a newer upstream version, set `NEO23X0_REF` to the new commit and update the hash:

```bash
REF=<new-commit-sha>
curl -fsSL "https://raw.githubusercontent.com/Neo23x0/auditd/$REF/audit.rules" | sha256sum
```

Pinning by commit + hash keeps installs reproducible and tamper-evident without copying upstream
rules into this repo.
