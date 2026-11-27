"""Password Strength Analyzer & Secure Generator.

Evaluates password strength using regular expressions, classifies passwords as
Weak, Medium, or Strong with actionable improvement suggestions, generates
cryptographically random passwords with ``secrets``, and demonstrates
SHA-256 cryptographic hashing with ``hashlib``.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import re
import secrets
import string
import sys
from typing import Sequence

MIN_LENGTH = 8
RECOMMENDED_LENGTH = 12
MAX_GENERATED_LENGTH = 128

UPPERCASE_CHARS = string.ascii_uppercase
LOWERCASE_CHARS = string.ascii_lowercase
DIGIT_CHARS = string.digits
SPECIAL_CHARS = "!@#$%^&*()-_=+[]{}|;:,.<>?/~`"

UPPERCASE_PATTERN = re.compile(r"[A-Z]")
LOWERCASE_PATTERN = re.compile(r"[a-z]")
DIGIT_PATTERN = re.compile(r"\d")
SPECIAL_PATTERN = re.compile(f"[{re.escape(SPECIAL_CHARS)}]")
WHITESPACE_PATTERN = re.compile(r"\s")
REPEATED_RUN_PATTERN = re.compile(r"(.)\1{2,}")

COMMON_WEAK_PASSWORDS = frozenset(
    {
        "password",
        "password123",
        "12345678",
        "123456789",
        "qwerty123",
        "admin123",
        "letmein1",
        "welcome1",
        "iloveyou",
        "pass1234",
    }
)


@dataclass(frozen=True)
class PasswordAnalysis:
    """Structured result of a password strength evaluation."""

    strength: str
    score: int
    max_score: int
    length: int
    has_min_length: bool
    has_uppercase: bool
    has_lowercase: bool
    has_digit: bool
    has_special: bool
    suggestions: tuple[str, ...]
    sha256_hash: str


def hash_password_sha256(password: str) -> str:
    """Return the hexadecimal SHA-256 digest of ``password``."""
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def analyze_password(password: str) -> PasswordAnalysis:
    """Evaluate ``password`` against length and character-diversity rules.

    Core criteria (1 point each, max 5):
      1. Minimum length (>= 8 characters)
      2. At least one uppercase letter (A-Z)
      3. At least one lowercase letter (a-z)
      4. At least one digit (0-9)
      5. At least one special symbol

    Classification:
      - ``Weak``: shorter than 8 characters, matches a known common password,
        or meets 2 or fewer core criteria.
      - ``Medium``: meets 3 or 4 core criteria (with length >= 8).
      - ``Strong``: meets all 5 core criteria and is not a common password.
    """
    length = len(password)
    has_min_length = length >= MIN_LENGTH
    has_uppercase = bool(UPPERCASE_PATTERN.search(password))
    has_lowercase = bool(LOWERCASE_PATTERN.search(password))
    has_digit = bool(DIGIT_PATTERN.search(password))
    has_special = bool(SPECIAL_PATTERN.search(password))

    checks = (
        has_min_length,
        has_uppercase,
        has_lowercase,
        has_digit,
        has_special,
    )
    score = sum(1 for passed in checks if passed)

    suggestions: list[str] = []
    if not has_min_length:
        suggestions.append(
            f"Increase password length to at least {MIN_LENGTH} characters "
            f"({RECOMMENDED_LENGTH}+ recommended)."
        )
    elif length < RECOMMENDED_LENGTH:
        suggestions.append(
            f"Consider using {RECOMMENDED_LENGTH} or more characters for stronger resistance against brute-force attacks."
        )

    if not has_uppercase:
        suggestions.append("Add at least one uppercase letter (A-Z).")
    if not has_lowercase:
        suggestions.append("Add at least one lowercase letter (a-z).")
    if not has_digit:
        suggestions.append("Add at least one digit (0-9).")
    if not has_special:
        suggestions.append(
            f"Add at least one special symbol (e.g. {SPECIAL_CHARS[:10]})."
        )

    if WHITESPACE_PATTERN.search(password):
        suggestions.append("Avoid spaces or whitespace characters unless specifically supported.")
    if REPEATED_RUN_PATTERN.search(password):
        suggestions.append("Avoid repeating the same character 3 or more times in a row.")

    is_common = password.strip().lower() in COMMON_WEAK_PASSWORDS
    if is_common:
        suggestions.insert(0, "Avoid commonly used or easily guessed passwords.")

    if not has_min_length or is_common or score <= 2:
        strength = "Weak"
    elif score < 5:
        strength = "Medium"
    else:
        strength = "Strong"

    return PasswordAnalysis(
        strength=strength,
        score=score,
        max_score=len(checks),
        length=length,
        has_min_length=has_min_length,
        has_uppercase=has_uppercase,
        has_lowercase=has_lowercase,
        has_digit=has_digit,
        has_special=has_special,
        suggestions=tuple(suggestions),
        sha256_hash=hash_password_sha256(password),
    )


def generate_password(length: int = 16) -> str:
    """Generate a cryptographically secure random password of ``length``.

    Guarantees at least one uppercase letter, lowercase letter, digit, and
    special symbol, using ``secrets`` for unbiased selection and shuffling.
    """
    if length < MIN_LENGTH or length > MAX_GENERATED_LENGTH:
        raise ValueError(
            f"Password length must be between {MIN_LENGTH} and {MAX_GENERATED_LENGTH}."
        )

    required_chars = [
        secrets.choice(UPPERCASE_CHARS),
        secrets.choice(LOWERCASE_CHARS),
        secrets.choice(DIGIT_CHARS),
        secrets.choice(SPECIAL_CHARS),
    ]

    all_chars = UPPERCASE_CHARS + LOWERCASE_CHARS + DIGIT_CHARS + SPECIAL_CHARS
    remaining_chars = [
        secrets.choice(all_chars) for _ in range(length - len(required_chars))
    ]

    password_chars = required_chars + remaining_chars
    secrets.SystemRandom().shuffle(password_chars)
    return "".join(password_chars)


def format_analysis(analysis: PasswordAnalysis) -> str:
    """Format a ``PasswordAnalysis`` report for console output."""
    def mark(passed: bool) -> str:
        return "[PASS]" if passed else "[FAIL]"

    lines = [
        "",
        "=== Password Analysis Report ===",
        f"Strength Classification : {analysis.strength} ({analysis.score}/{analysis.max_score} criteria met)",
        f"Length                  : {analysis.length} characters",
        "",
        "Security Checks:",
        f"  {mark(analysis.has_min_length)} Minimum length (>= {MIN_LENGTH} chars)",
        f"  {mark(analysis.has_uppercase)} Uppercase letter (A-Z)",
        f"  {mark(analysis.has_lowercase)} Lowercase letter (a-z)",
        f"  {mark(analysis.has_digit)} Digit (0-9)",
        f"  {mark(analysis.has_special)} Special symbol",
    ]

    if analysis.suggestions:
        lines.append("")
        lines.append("Improvement Suggestions:")
        for idx, suggestion in enumerate(analysis.suggestions, start=1):
            lines.append(f"  {idx}. {suggestion}")
    else:
        lines.append("")
        lines.append("Improvement Suggestions: None — meets all recommended criteria!")

    lines.extend(
        [
            "",
            "Cryptographic Hash (SHA-256):",
            f"  {analysis.sha256_hash}",
            "  (Note: SHA-256 demonstrates hashing here; production apps should use salted Argon2/bcrypt/scrypt.)",
            "================================",
        ]
    )
    return "\n".join(lines)


def prompt_int(prompt_text: str, default: int) -> int:
    """Prompt the user for an integer with a fallback default."""
    raw = input(f"{prompt_text} [default: {default}]: ").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"Invalid number '{raw}'. Please enter an integer.") from exc


def run_interactive() -> int:
    """Run the interactive console menu."""
    print("Password Strength Analyzer & Secure Generator")
    print("-" * 45)

    while True:
        print("\nChoose an option:")
        print("  1. Analyze a password")
        print("  2. Generate a strong random password")
        print("  3. Exit")

        choice = input("Enter choice (1-3): ").strip()

        if choice == "1":
            password = input("Enter a password to analyze: ")
            if not password:
                print("Password cannot be empty.")
                continue
            analysis = analyze_password(password)
            print(format_analysis(analysis))
        elif choice == "2":
            try:
                length = prompt_int(
                    f"Enter desired password length ({MIN_LENGTH}-{MAX_GENERATED_LENGTH})",
                    default=16,
                )
                generated = generate_password(length)
            except ValueError as err:
                print(f"Error: {err}")
                continue

            print(f"\nGenerated Password: {generated}")
            analysis = analyze_password(generated)
            print(format_analysis(analysis))
        elif choice == "3":
            print("Goodbye.")
            return 0
        else:
            print("Invalid choice. Please enter 1, 2, or 3.")


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Analyze password strength, generate strong passwords, and compute SHA-256 hashes."
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "-a",
        "--analyze",
        metavar="PASSWORD",
        help="Analyze the provided password non-interactively.",
    )
    group.add_argument(
        "-g",
        "--generate",
        action="store_true",
        help="Generate a strong random password non-interactively.",
    )
    parser.add_argument(
        "-l",
        "--length",
        type=int,
        default=16,
        help=f"Desired password length when using --generate ({MIN_LENGTH}-{MAX_GENERATED_LENGTH}, default: 16).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.analyze is not None:
        analysis = analyze_password(args.analyze)
        print(format_analysis(analysis))
        return 0

    if args.generate:
        try:
            generated = generate_password(args.length)
        except ValueError as err:
            print(f"Error: {err}", file=sys.stderr)
            return 2
        print(f"Generated Password: {generated}")
        analysis = analyze_password(generated)
        print(format_analysis(analysis))
        return 0

    return run_interactive()


if __name__ == "__main__":
    raise SystemExit(main())
