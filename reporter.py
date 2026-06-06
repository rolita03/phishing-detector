# ─────────────────────────────────────────────
# reporter.py — Formats and prints the CLI report
# Optionally saves to a .txt file with --report flag
# ─────────────────────────────────────────────

from datetime import datetime


# Risk level display with color codes for terminal
LEVEL_COLORS = {
    "LOW":    "\033[92m",   # green
    "MEDIUM": "\033[93m",   # yellow
    "HIGH":   "\033[91m",   # red
}
RESET_COLOR = "\033[0m"

# Check label display
CHECK_LABELS = {
    "KEYWORD": "[K] Keyword",
    "URL":     "[U] URL    ",
    "SENDER":  "[S] Sender ",
    "HEADER":  "[H] Header ",
}


def format_report(flags: list[dict], score: int, risk_level: str) -> str:
    """
    Builds the full report as a string.
    Used for both screen output and file saving.
    """
    lines = []
    lines.append("=" * 60)
    lines.append("  PHISHING DETECTOR — SCAN REPORT")
    lines.append(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("=" * 60)
    lines.append("")

    # Score and risk level
    lines.append(f"  Total Risk Score : {score}")
    lines.append(f"  Risk Level       : {risk_level}")
    lines.append("")

    # Flagged items
    if not flags:
        lines.append("  No suspicious indicators found.")
    else:
        lines.append(f"  Flagged Items ({len(flags)} total):")
        lines.append("  " + "-" * 56)
        for flag in flags:
            label = CHECK_LABELS.get(flag["check"], flag["check"])
            lines.append(f"  {label}  (+{flag['weight']:>2})  {flag['reason']}")

    lines.append("")
    lines.append("=" * 60)

    return "\n".join(lines)


def print_report(flags: list[dict], score: int, risk_level: str) -> None:
    """Prints the report to terminal with color on the risk level."""
    report = format_report(flags, score, risk_level)

    # Apply color to the risk level line only
    color = LEVEL_COLORS.get(risk_level, "")
    colored_report = report.replace(
        f"Risk Level       : {risk_level}",
        f"Risk Level       : {color}{risk_level}{RESET_COLOR}"
    )
    print(colored_report)


def save_report(flags: list[dict], score: int, risk_level: str, output_path: str) -> None:
    """Saves the plain text report to a file."""
    report = format_report(flags, score, risk_level)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(report)
    print(f"\n  Report saved to: {output_path}")
