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
| `b8a-alert.png` | `[15]` 3.2 alert table | ALERT-000001, severity High, confidence 75 |
| `b8b-threat-intel.png` | `[16]` 3.3 threat intel | the URLhaus verdict and summary |
| `b8c-confidence.png` | `[17]` 3.4 confidence | the reason lines and the queue |

Check before committing: no API key, no personal paths or names you do not want public.
