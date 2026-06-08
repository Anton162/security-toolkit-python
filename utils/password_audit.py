#!/usr/bin/env python3
"""
Password Audit Tool — check password strength and test against known breach databases (HIBP).
Uses k-Anonymity: only the first 5 characters of the SHA-1 hash are sent — the password is never transmitted.
"""

import argparse
import hashlib
import urllib.request
import urllib.error
import re
import getpass
from dataclasses import dataclass


@dataclass
class StrengthResult:
    score: int          # 0–100
    level: str
    issues: list[str]
    suggestions: list[str]


def check_strength(password: str) -> StrengthResult:
    issues, suggestions = [], []
    score = 0
    length = len(password)

    if length >= 20:   score += 30
    elif length >= 16: score += 25
    elif length >= 12: score += 20
    elif length >= 8:  score += 10
    else:
        issues.append(f"Too short ({length} characters)")
        suggestions.append("Use at least 12 characters")

    has_lower   = bool(re.search(r"[a-z]", password))
    has_upper   = bool(re.search(r"[A-Z]", password))
    has_digit   = bool(re.search(r"\d", password))
    has_special = bool(re.search(r"[!@#$%^&*()\-_=+\[\]{};:'\",.<>/?\\|`~]", password))

    score += sum([has_lower, has_upper, has_digit, has_special]) * 10

    if not has_upper:   issues.append("No uppercase letters"); suggestions.append("Add uppercase letters (A-Z)")
    if not has_lower:   issues.append("No lowercase letters"); suggestions.append("Add lowercase letters (a-z)")
    if not has_digit:   issues.append("No digits");            suggestions.append("Add digits (0-9)")
    if not has_special: issues.append("No special characters"); suggestions.append("Add symbols: !@#$%^&*()")

    if re.search(r"(.)\1{2,}", password):
        score -= 10
        issues.append("Repeated characters (aaa, 111)")
        suggestions.append("Avoid three or more consecutive identical characters")

    for seq in ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl"]:
        for i in range(len(seq) - 2):
            chunk = seq[i:i+3]
            if chunk in password.lower() or chunk[::-1] in password.lower():
                score -= 10
                issues.append(f"Keyboard sequence detected ({chunk})")
                suggestions.append("Avoid sequential characters (abc, 123, qwe)")
                break

    common = ["password", "123456", "qwerty", "admin", "letmein", "welcome",
              "monkey", "dragon", "master", "sunshine", "password1", "12345678"]
    if password.lower() in common:
        score = 0
        issues.append("Password is in the top most-common passwords list!")
        suggestions.append("Use a unique password not found in any dictionary")

    score = max(0, min(100, score))
    level = ("Very Strong" if score >= 80 else "Strong" if score >= 65
             else "Fair" if score >= 45 else "Weak" if score >= 25 else "Very Weak")

    return StrengthResult(score=score, level=level, issues=issues, suggestions=suggestions)


def check_hibp(password: str) -> int:
    """
    Check the password against Have I Been Pwned using k-Anonymity.
    Only the first 5 chars of the SHA-1 hash are sent — full password never leaves the device.
    Returns the breach count (0 = not found, -1 = network error).
    """
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    req = urllib.request.Request(
        f"https://api.pwnedpasswords.com/range/{prefix}",
        headers={"User-Agent": "PasswordAuditTool/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            for line in resp.read().decode().splitlines():
                h, count = line.split(":")
                if h == suffix:
                    return int(count)
        return 0
    except urllib.error.URLError:
        return -1


COLORS = {"red": "\033[91m", "yellow": "\033[93m", "green": "\033[92m",
          "cyan": "\033[96m", "reset": "\033[0m", "bold": "\033[1m"}

def c(text, color): return f"{COLORS.get(color,'')}{text}{COLORS['reset']}"


def print_result(password: str, strength: StrengthResult, pwned_count: int, mask: bool):
    display = "*" * len(password) if mask else password
    filled = "█" * (strength.score // 5)
    empty  = "░" * (20 - strength.score // 5)
    bar_color = "green" if strength.score >= 65 else "yellow" if strength.score >= 45 else "red"

    print(f"\n{'='*50}")
    print(f"  Password : {display}")
    print(f"  Score    : {c(filled + empty, bar_color)} {strength.score}/100")
    print(f"  Level    : {c(strength.level, bar_color)}")

    if strength.issues:
        print(f"\n  Issues:")
        for issue in strength.issues:
            print(f"    ✗ {c(issue, 'red')}")

    if strength.suggestions:
        print(f"\n  Recommendations:")
        for s in strength.suggestions:
            print(f"    → {s}")

    if pwned_count == -1:
        print(f"\n  HIBP     : {c('Network error (check unavailable)', 'yellow')}")
    elif pwned_count == 0:
        print(f"\n  HIBP     : {c('Not found in any breach database ✓', 'green')}")
    else:
        print(f"\n  HIBP     : {c(f'FOUND IN {pwned_count:,} BREACHES!', 'red')}")

    print(f"{'='*50}\n")


def audit_file(filepath: str, hibp: bool, mask: bool):
    try:
        with open(filepath, encoding="utf-8", errors="ignore") as f:
            passwords = [ln.strip() for ln in f if ln.strip()]
    except FileNotFoundError:
        print(f"[!] File not found: {filepath}")
        return

    print(f"\n[*] Auditing {len(passwords)} passwords from file...\n")
    for pwd in passwords:
        print_result(pwd, check_strength(pwd), check_hibp(pwd) if hibp else -1, mask)


def main():
    parser = argparse.ArgumentParser(
        description="Password Audit — strength analysis and breach check",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python password_audit.py                     # interactive (hidden input)
  python password_audit.py -p "MyP@ss123"
  python password_audit.py -f passwords.txt --no-hibp
  python password_audit.py -p "secret" --mask

Privacy:
  HIBP uses k-Anonymity — only the first 5 chars of the SHA-1 hash
  are sent to the server. The password itself never leaves your device.
        """,
    )
    parser.add_argument("-p", "--password", help="Password to check")
    parser.add_argument("-f", "--file", help="File with one password per line")
    parser.add_argument("--no-hibp", action="store_true", help="Skip HIBP API check")
    parser.add_argument("--mask", action="store_true", help="Mask password in output (***)")

    args = parser.parse_args()

    if args.file:
        audit_file(args.file, hibp=not args.no_hibp, mask=args.mask)
        return

    password = args.password or getpass.getpass("  Enter password (hidden): ")
    if not password:
        print("[!] Empty password"); return

    print("\n  [*] Analysing...", end=" ")
    strength = check_strength(password)
    pwned = check_hibp(password) if not args.no_hibp else -1
    print("done.")
    print_result(password, strength, pwned, mask=args.mask)


if __name__ == "__main__":
    main()
