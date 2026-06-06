# ─────────────────────────────────────────────
# main.py — Entry point
#
# Usage:
#   python main.py                        (paste email text manually)
#   python main.py samples/email.txt      (load from file)
#   python main.py samples/email.txt --report   (load + save report)
# ─────────────────────────────────────────────

import sys
import os
from scanner import run_all_checks
from scorer import calculate_score, get_risk_level
from reporter import print_report, save_report


def load_email_from_file(filepath: str) -> str:
    """Reads email text from a .txt file."""
    if not os.path.exists(filepath):
        print(f"Error: File not found — {filepath}")
        sys.exit(1)
    with open(filepath, "r", encoding="utf-8") as f:
        return f.read()


def load_email_from_input() -> str:
    """Prompts user to paste email text directly into terminal."""
    print("Paste the email text below.")
    print("When done, press Enter then Ctrl+D (Mac/Linux) or Ctrl+Z then Enter (Windows):")
    print("-" * 60)
    lines = []
    try:
        while True:
            line = input()
            lines.append(line)
    except EOFError:
        pass
    return "\n".join(lines)


def main():
    args = sys.argv[1:]  # everything after "python main.py"

    save_to_file = "--report" in args
    file_args = [a for a in args if not a.startswith("--")]

    # ── STEP 1: Get email text ────────────────────────────────
    if file_args:
        filepath = file_args[0]
        print(f"\nLoading email from: {filepath}")
        email_text = load_email_from_file(filepath)
    else:
        email_text = load_email_from_input()

    if not email_text.strip():
        print("Error: No email content provided.")
        sys.exit(1)

    print("\nScanning email...")

    # ── STEP 2: Run all 4 scanner checks ─────────────────────
    flags = run_all_checks(email_text)

    # ── STEP 3: Calculate score and risk level ────────────────
    score = calculate_score(flags)
    risk_level = get_risk_level(score)

    # ── STEP 4: Print report ──────────────────────────────────
    print_report(flags, score, risk_level)

    # ── Optional: Save report to file ────────────────────────
    if save_to_file:
        # Save next to the input file, or in current directory
        if file_args:
            base = os.path.splitext(file_args[0])[0]
            output_path = f"{base}_report.txt"
        else:
            output_path = "phishing_report.txt"
        save_report(flags, score, risk_level, output_path)


if __name__ == "__main__":
    main()
