# Evidence screenshots for SOLUTION.md (section B)

Run the notebook with **Kernel -> Restart & Run All** (with `URLHAUS_AUTH_KEY` set), then screenshot each cell's output and save it here with exactly these names:

| File | Notebook cell | What it must show |
|---|---|---|
| `b1-data-quality.png` | `[4]` Part 1 parse cell | `validate_silver` report: rows 28017, problems [] |
| `b2-dns-baseline.png` | `[8]` 2.5 A1 DNS baseline | winword.exe → www.mediafire.com, is_allowed_domain false |
| `b3-timing.png` | `[9]` 2.5 A2 timing | mediafire at 2.668 s after Word started |
| `b4-detection.png` | `[10]` 2.6 detection rule (the result, not the SQL) | confirmed true, dest_ip 104.16.54.48, port 443 |
| `b5-validation.png` | `[11]` 2.7 validation and `[13]` 2.12 rule library | "Validation passed: 1 alert" and the rule-library tables |
| `b6-pivot.png` | `[12]` 2.11 response pivot | 46 connections, 17 IPs, 0 child processes |
| `b7-session.png` | `[14]` 2.13 scoping R2, step 4 | 7-Zip twice, then Word, same logon session |
| `b8-scoping.png` | `[14]` 2.13 scoping R2, steps 3 and 6 + the summary lines | spread: Word only; coverage: Event 7 = 4, Event 15 = 0; all 6 steps ran |
| `b9a-alert.png` | `[16]` 3.2 alert table | ALERT-000001, severity High, confidence 75 |
| `b9b-threat-intel.png` | `[17]` 3.3 threat intel | the URLhaus verdict and summary |
| `b9c-confidence.png` | `[18]` 3.4 confidence | the reason lines and the queue |

Check before committing: no API key, no personal paths or names you do not want public.
