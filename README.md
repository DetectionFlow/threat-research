# threat-research

DetectionFlow threat research.

- `threats/` - detection packs organised by threat, in [UDLF](https://github.com/DetectionFlow/udlf-schema) format
- `logging_configs/` - logging configurations optimised for threat detection ([auditd](logging_configs/auditd/),
  [Sysmon for Linux](logging_configs/sysmon/))

## Threats

| Threat | Detections | What it covers |
|---|---|---|
| [NemesIIS (CVE-2026-142748)](threats/NemesIIS/) | 23 | Post-exploitation on IIS servers running classic ASP.NET |
| [PHP2Shell](threats/PHP2Shell/) | 4 | PHP memory exhaustion and session decode failures in Apache and nginx error logs |

## License

[MIT](LICENSE). Detections translated from open-source projects keep their upstream licence, stated in
each threat's README and in the detection's `links`.
