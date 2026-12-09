# threat-research

DetectionFlow threat research.

- `detections/` - detections in [UDLF](https://github.com/DetectionFlow/udlf-schema) format, each with
  SPL, Elastic, CrowdStrike CQL, Sentinel KQL and Google SecOps YARA-L variants
- `threats/` - detection packs organised by threat: [NemesIIS (CVE-2026-142748)](threats/NemesIIS/)
- `logging_configs/` - logging configurations optimised for threat detection ([auditd](logging_configs/auditd/),
  [Sysmon for Linux](logging_configs/sysmon/))

## Detections

| Detection | Threat | Severity |
|---|---|---|
| [PHP Memory Exhaustion Before Script Execution](detections/application/php-preparse-oom-fatal.udlf.yaml) | PHP2Shell | Medium |
| [PHP Memory Exhaustion Before Script Execution - Burst](detections/application/php-preparse-oom-burst.udlf.yaml) | PHP2Shell | High |
| [PHP Session Decode Failure](detections/application/php-session-decode-failure.udlf.yaml) | PHP2Shell | Medium |
| [PHP Memory Exhaustion Followed By Session Decode Failure](detections/application/php-oom-then-session-decode.udlf.yaml) | PHP2Shell | High |

Queries target each platform's default onboarding for Apache and nginx error logs. Where no default
exists, a named placeholder is used. See `implementation_guidance` in each detection.

## License

[MIT](LICENSE)
