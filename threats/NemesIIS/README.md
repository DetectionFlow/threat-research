# NemesIIS (CVE-2026-142748)

Post-exploitation detections for NemesIIS, a pre-authentication remote code execution bug in classic
ASP.NET on .NET Framework under IIS (CVSS 9.8). One crafted GET request runs code as the application
pool's account. Microsoft fixed it in the 8 December 2026 .NET Framework update, and attackers were
exploiting it 5 h 26 m later.

Patching closes the hole but does not remove an attacker who is already in, and a stolen ASP.NET
`machineKey` keeps working after the patch. These detections cover what attackers did next in public
incident reports, grouped into seven themes.

Every detection here is an open-source rule translated into [UDLF](https://github.com/DetectionFlow/udlf-schema)
with its logic unchanged. Each file's `links` entry points to the upstream rule and its licence.

## 1. Web worker foothold

`w3wp.exe` starting `vbc.exe` in pairs, `cmd.exe` writing to `C:\Windows\TEMP\o_[a-z0-9]{6}.txt`, and
discovery commands (`whoami`, `hostname`, `ipconfig`) under the IIS worker.

| Detection | Language | Upstream |
|---|---|---|
| [Suspicious Process By Web Server Process](detections/suspicious-process-by-web-server-process-51915532.udlf.yaml) | Sigma | SigmaHQ |
| [Web or Application Server Spawning a Shell](detections/web-or-application-server-spawning-a-shell-cf826066.udlf.yaml) | SPL | Splunk ESCU |
| [Suspect Child Process to IIS Worker Process (w3wp.exe) - Potential Exploitation](detections/suspect-child-process-to-iis-worker-process-w3wpexe-potential-exploitation-04239eab.udlf.yaml) | KQL | Azure Sentinel |

## 2. NukeRAT C2 and webshells

Webshells written into the webroot by `w3wp.exe`, NukeRAT downloads from
`kaquanhao.oss-cn-hongkong[.]aliyuncs[.]com`, and C2 over the Telegram or Discord APIs.

| Detection | Language | Upstream |
|---|---|---|
| [Exchange IIS Worker Dropping Webshells](detections/exchange-iis-worker-dropping-webshells-3538d07c.udlf.yaml) | KQL | Azure Sentinel |
| [Possible webshell drop](detections/possible-webshell-drop-83ae5e51.udlf.yaml) | KQL | Azure Sentinel |
| [Suspicious Non-Browser Network Communication With Telegram API](detections/suspicious-non-browser-network-communication-with-telegram-api-d87acfea.udlf.yaml) | Sigma | SigmaHQ |

## 3. GodPotato privilege escalation

`certutil -urlcache` fetching `GodPotato-NET4.exe` as `C:\Windows\Temp\gp.exe`, then a service account
starting a SYSTEM process.

| Detection | Language | Upstream |
|---|---|---|
| [Windows Potato Privilege Escalation Tool Execution](detections/windows-potato-privilege-escalation-tool-execution-81b19dd6.udlf.yaml) | SPL | Splunk ESCU |
| [Suspicious Download Via Certutil.EXE](detections/suspicious-download-via-certutilexe-c57e441c.udlf.yaml) | Sigma | SigmaHQ |
| [Suspicious Child Process Created as System](detections/suspicious-child-process-created-as-system-1336cdbb.udlf.yaml) | Sigma | SigmaHQ |

## 4. XMRig cryptominer

A downloaded `.bat` that installs and runs XMRig.

| Detection | Language | Upstream |
|---|---|---|
| [Potential Crypto Mining Activity](detections/potential-crypto-mining-activity-2070de6e.udlf.yaml) | Sigma | SigmaHQ |
| [Network Communication With Crypto Mining Pool](detections/network-communication-with-crypto-mining-pool-4cc1ca5e.udlf.yaml) | Sigma | SigmaHQ |
| [DNS events related to mining pools](detections/dns-events-related-to-mining-pools-0611570a.udlf.yaml) | KQL | Azure Sentinel |

## 5. Secrets hunting

`findstr /si` across `C:\inetpub\wwwroot` for `AWS_ACCESS_KEY_ID`, `connectionString` and `machineKey`,
and decryption of IIS connection strings.

| Detection | Language | Upstream |
|---|---|---|
| [Potential Password Reconnaissance Via Findstr.EXE](detections/potential-password-reconnaissance-via-findstrexe-d820c5e0.udlf.yaml) | Sigma | SigmaHQ |
| [Microsoft IIS Connection Strings Decryption](detections/microsoft-iis-connection-strings-decryption-2d278726.udlf.yaml) | Sigma | SigmaHQ |
| [Microsoft IIS Service Account Password Dumped](detections/microsoft-iis-service-account-password-dumped-4a612095.udlf.yaml) | Sigma | SigmaHQ |

## 6. machineKey persistence

A stolen `machineKey` lets an attacker forge ViewState and run code again after patching. No
open-source detection covers this yet. Rotate the key on any server that shows signs of compromise,
and alert on ASP.NET ViewState verification failures and on `w3wp.exe` child processes on patched
servers.

## 7. Watch: Cobalt Strike

Reported after NemesIIS exploitation but not confirmed first-hand. Standard beacon coverage:

| Detection | Language | Upstream |
|---|---|---|
| [CobaltStrike Named Pipe Patterns](detections/cobaltstrike-named-pipe-patterns-33e2464e.udlf.yaml) | Sigma | SigmaHQ |
| [Windows Suspicious C2 Named Pipe](detections/windows-suspicious-c2-named-pipe-f11c1478.udlf.yaml) | SPL | Splunk ESCU |
| [Cobalt Strike DNS Beaconing](detections/cobalt-strike-dns-beaconing-2836194c.udlf.yaml) | Sigma | SigmaHQ |

## Licences

These rules keep their upstream licences, not this repository's MIT licence:
[Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License) for SigmaHQ,
[Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0) for Splunk ESCU and
[MIT](https://github.com/Azure/Azure-Sentinel/blob/master/LICENSE) for Azure Sentinel.

## Sources

- [Huntress: Exploitation of NemesIIS targets IIS servers running ASP.NET](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)
- [Searchlight Cyber: NemesIIS, the path to RCE in Microsoft IIS](https://www.slcyber.io/research/nemesiis-writeup)
- [VulnCheck: CVE-2026-142748 root-cause analysis](https://www.vulncheck.com/blog/cve-2026-142748-nemesiis)
- [Microsoft Security Update Guide: CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
