# Phishing Detector

## How to run

```bash
# Scan a file
python main.py samples/phishing_email.txt

# Scan a file and save report
python main.py samples/phishing_email.txt --report

# Paste email manually
python main.py
```

## Files

| File | Purpose |
|---|---|
| `main.py` | Entry point — handles input and wires everything together |
| `scanner.py` | Four checks: keywords, URLs, sender, headers |
| `scorer.py` | Tallies score and assigns LOW / MEDIUM / HIGH |
| `reporter.py` | Formats and prints the CLI report |
| `keywords.py` | All weights and thresholds — tune here for feedback loop |
| `samples/` | Test emails |

## Tuning (Feedback Loop)

Edit `keywords.py` to adjust:
- Add/remove phishing phrases in `PHISHING_KEYWORDS`
- Change individual phrase weights
- Adjust `THRESHOLD_LOW` and `THRESHOLD_MEDIUM` boundaries
- Change check weights like `URL_IP_WEIGHT`, `SENDER_MISMATCH_WEIGHT`

No other file needs to change.
