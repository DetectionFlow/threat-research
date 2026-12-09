# NemesIIS (CVE-2026-142748)

Post-exploitation detections for NemesIIS, a pre-authentication remote code execution bug in classic
ASP.NET on .NET Framework under IIS (CVSS 9.8). One crafted GET request runs code as the application
pool's account. Microsoft fixed it in the 8 December 2026 .NET Framework update, and attackers were
exploiting it 5 h 26 m later.

Patching closes the hole but does not remove an attacker who is already in, and a stolen ASP.NET
`machineKey` keeps working after the patch. These detections cover what attackers did next in public
incident reports, grouped into seven themes.

All detections are in [UDLF](https://github.com/DetectionFlow/udlf-schema) format, in two folders:

- [`custom/`](custom/) - five detections written by DetectionFlow for NemesIIS, with the lookup and filter macros
  they use (MIT licence).
- [`opensource/`](opensource/) - 18 open-source rules translated with their logic unchanged. Each file's `links`
  entry points to the upstream rule and its licence.

## DetectionFlow detections

| Detection | Language | Theme |
|---|---|---|
| [IIS Worker Process Starts the VB.NET Compiler](custom/detections/iis-worker-process-starts-the-vbnet-compiler-652fff1b.udlf.yaml) | SPL | The exploit compile itself |
| [IIS Worker Process Starts an Unexpected Child Process](custom/detections/iis-worker-process-starts-an-unexpected-child-process-5a3e4442.udlf.yaml) | SPL | 1. Web worker foothold |
| [NemesIIS Loader Output File Written to Temp](custom/detections/nemesiis-loader-output-file-written-to-temp-3d8ba4fe.udlf.yaml) | KQL | 1. Web worker foothold |
| [Executable Run from Temp or Public Folder in IIS App-Pool Context](custom/detections/executable-run-from-temp-or-public-folder-in-iis-app-pool-context-ca476b00.udlf.yaml) | SPL | 2-4. Implants, GodPotato, XMRig |
| [Executable or Script Dropped to a Temp Folder by an IIS Worker](custom/detections/executable-or-script-dropped-to-a-temp-folder-by-an-iis-worker-183d54b2.udlf.yaml) | KQL | 2-4. Implants, GodPotato, XMRig |

The SPL detections need the ESCU macros they reference, plus the files in [`custom/macros/`](custom/macros/) and
[`custom/lookups/`](custom/lookups/). The filter macros are empty, and the allowlist holds only Windows and .NET
Framework children. Before enabling, baseline each detection on your own data and add your benign sources: VB.NET
application pools to the VB.NET compiler filter, and other benign `w3wp.exe` children to the allowlist.

## Open-source detections by theme

### 1. Web worker foothold

`w3wp.exe` starting `vbc.exe` in pairs, `cmd.exe` writing to `C:\Windows\TEMP\o_[a-z0-9]{6}.txt`, and
discovery commands (`whoami`, `hostname`, `ipconfig`) under the IIS worker.

| Detection | Language | Upstream |
|---|---|---|
| [Suspicious Process By Web Server Process](opensource/suspicious-process-by-web-server-process-51915532.udlf.yaml) | Sigma | SigmaHQ |
| [Web or Application Server Spawning a Shell](opensource/web-or-application-server-spawning-a-shell-cf826066.udlf.yaml) | SPL | Splunk ESCU |
| [Suspect Child Process to IIS Worker Process (w3wp.exe) - Potential Exploitation](opensource/suspect-child-process-to-iis-worker-process-w3wpexe-potential-exploitation-04239eab.udlf.yaml) | KQL | Azure Sentinel |

### 2. NukeRAT C2 and webshells

Webshells written into the webroot by `w3wp.exe`, NukeRAT downloads from
`kaquanhao.oss-cn-hongkong[.]aliyuncs[.]com`, and C2 over the Telegram or Discord APIs.

| Detection | Language | Upstream |
|---|---|---|
| [Exchange IIS Worker Dropping Webshells](opensource/exchange-iis-worker-dropping-webshells-3538d07c.udlf.yaml) | KQL | Azure Sentinel |
| [Possible webshell drop](opensource/possible-webshell-drop-83ae5e51.udlf.yaml) | KQL | Azure Sentinel |
| [Suspicious Non-Browser Network Communication With Telegram API](opensource/suspicious-non-browser-network-communication-with-telegram-api-d87acfea.udlf.yaml) | Sigma | SigmaHQ |

### 3. GodPotato privilege escalation

`certutil -urlcache` fetching `GodPotato-NET4.exe` as `C:\Windows\Temp\gp.exe`, then a service account
starting a SYSTEM process.

| Detection | Language | Upstream |
|---|---|---|
| [Windows Potato Privilege Escalation Tool Execution](opensource/windows-potato-privilege-escalation-tool-execution-81b19dd6.udlf.yaml) | SPL | Splunk ESCU |
| [Suspicious Download Via Certutil.EXE](opensource/suspicious-download-via-certutilexe-c57e441c.udlf.yaml) | Sigma | SigmaHQ |
| [Suspicious Child Process Created as System](opensource/suspicious-child-process-created-as-system-1336cdbb.udlf.yaml) | Sigma | SigmaHQ |

### 4. XMRig cryptominer

A downloaded `.bat` that installs and runs XMRig.

| Detection | Language | Upstream |
|---|---|---|
| [Potential Crypto Mining Activity](opensource/potential-crypto-mining-activity-2070de6e.udlf.yaml) | Sigma | SigmaHQ |
| [Network Communication With Crypto Mining Pool](opensource/network-communication-with-crypto-mining-pool-4cc1ca5e.udlf.yaml) | Sigma | SigmaHQ |
| [DNS events related to mining pools](opensource/dns-events-related-to-mining-pools-0611570a.udlf.yaml) | KQL | Azure Sentinel |

### 5. Secrets hunting

`findstr /si` across `C:\inetpub\wwwroot` for `AWS_ACCESS_KEY_ID`, `connectionString` and `machineKey`,
and decryption of IIS connection strings.

| Detection | Language | Upstream |
|---|---|---|
| [Potential Password Reconnaissance Via Findstr.EXE](opensource/potential-password-reconnaissance-via-findstrexe-d820c5e0.udlf.yaml) | Sigma | SigmaHQ |
| [Microsoft IIS Connection Strings Decryption](opensource/microsoft-iis-connection-strings-decryption-2d278726.udlf.yaml) | Sigma | SigmaHQ |
| [Microsoft IIS Service Account Password Dumped](opensource/microsoft-iis-service-account-password-dumped-4a612095.udlf.yaml) | Sigma | SigmaHQ |

### 6. machineKey persistence

A stolen `machineKey` lets an attacker forge ViewState and run code again after patching. No
open-source detection covers this yet. Rotate the key on any server that shows signs of compromise,
and alert on ASP.NET ViewState verification failures and on `w3wp.exe` child processes on patched
servers.

### 7. Watch: Cobalt Strike

Reported after NemesIIS exploitation but not confirmed first-hand. Standard beacon coverage:

| Detection | Language | Upstream |
|---|---|---|
| [CobaltStrike Named Pipe Patterns](opensource/cobaltstrike-named-pipe-patterns-33e2464e.udlf.yaml) | Sigma | SigmaHQ |
| [Windows Suspicious C2 Named Pipe](opensource/windows-suspicious-c2-named-pipe-f11c1478.udlf.yaml) | SPL | Splunk ESCU |
| [Cobalt Strike DNS Beaconing](opensource/cobalt-strike-dns-beaconing-2836194c.udlf.yaml) | Sigma | SigmaHQ |

## Licences

The rules in `opensource/` keep their upstream licences, not this repository's MIT licence:
[Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License) for SigmaHQ,
[Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0) for Splunk ESCU and
[MIT](https://github.com/Azure/Azure-Sentinel/blob/master/LICENSE) for Azure Sentinel.

## Sources

- [Huntress: Exploitation of NemesIIS targets IIS servers running ASP.NET](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)
- [Searchlight Cyber: NemesIIS, the path to RCE in Microsoft IIS](https://www.slcyber.io/research/nemesiis-writeup)
- [VulnCheck: CVE-2026-142748 root-cause analysis](https://www.vulncheck.com/blog/cve-2026-142748-nemesiis)
- [Microsoft Security Update Guide: CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
