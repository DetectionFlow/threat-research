# PHP2Shell

Detections in [UDLF](https://github.com/DetectionFlow/udlf-schema) format, each with SPL, Elastic,
CrowdStrike CQL, Sentinel KQL and Google SecOps YARA-L variants.

| Detection | Severity |
|---|---|
| [PHP Memory Exhaustion Before Script Execution](detections/php-preparse-oom-fatal.udlf.yaml) | Medium |
| [PHP Memory Exhaustion Before Script Execution - Burst](detections/php-preparse-oom-burst.udlf.yaml) | High |
| [PHP Session Decode Failure](detections/php-session-decode-failure.udlf.yaml) | Medium |
| [PHP Memory Exhaustion Followed By Session Decode Failure](detections/php-oom-then-session-decode.udlf.yaml) | High |

Queries target each platform's default onboarding for Apache and nginx error logs. Where no default
exists, a named placeholder is used. See `implementation_guidance` in each detection.
