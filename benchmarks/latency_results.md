# Guard latency benchmark

Steady-state runs per path: 1000

## Machine

- os: Windows-11-10.0.26300-SP0
- cpu_model: Intel64 Family 6 Model 183 Stepping 1, GenuineIntel
- cpu_count: 24
- python_version: 3.13.5
- sqlparse_version: 0.6.0
- bashlex_version: 0.18
- timestamp_utc: 2026-11-28T15:07:40.740435+00:00
- git_commit: 6fa116dbac4058f2885a18d5794e3a44f584cb7b

## Results

| Path | Cold-Start (ms) | Median (ms) | Mean (ms) | p95 (ms) | p99 (ms) | Max (ms) |
|---|---:|---:|---:|---:|---:|---:|
| CapToken HMAC-SHA256 | 0.024300 | 0.002600 | 0.002675 | 0.002800 | 0.004100 | 0.023900 |
| SQL SELECT allowed | 4.305200 | 0.758600 | 0.902982 | 1.390900 | 1.957200 | 8.982300 |
| SQL stacked DDL blocked | 0.547800 | 0.851700 | 0.840437 | 1.195800 | 1.658000 | 2.344100 |
| SQL restricted table blocked | 0.498300 | 0.588600 | 0.630996 | 0.943200 | 1.205100 | 1.695800 |
| Shell trusted allowlist | 0.543800 | 0.580350 | 0.531150 | 0.734200 | 0.845700 | 1.154400 |
| Shell tainted block | 0.254200 | 0.400950 | 0.363601 | 0.552000 | 0.712800 | 3.043000 |
| Webhook trusted DLP | 0.487600 | 0.457900 | 0.409529 | 0.618800 | 0.778100 | 1.191100 |
| Webhook tainted egress | 0.573800 | 0.399900 | 0.379571 | 0.583800 | 0.701800 | 1.868200 |
| Ingest guard only (PDF I/O excluded) | 0.192100 | 0.285550 | 0.319646 | 0.532900 | 0.698100 | 3.658900 |
