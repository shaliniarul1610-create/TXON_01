# Password Strength Analyzer & Secure Generator

A Python standard-library CLI utility (`re`, `secrets`, `hashlib`) that evaluates password strength, classifies passwords as **Weak**, **Medium**, or **Strong** with improvement suggestions, generates cryptographically random passwords at a chosen length, and demonstrates SHA-256 hashing.

## Features

- **Regex-based Security Checks (`re`)**:
  - Minimum length (`>= 8` characters; recommends `12+`)
  - Uppercase letters (`A-Z`)
  - Lowercase letters (`a-z`)
  - Digits (`0-9`)
  - Special symbols (`!@#$%^&*()-_=+[]{}|;:,.<>?/~` `)
  - Additional checks for whitespace, repeated character runs, and common weak passwords
- **Strength Classification & Suggestions**:
  - Classifies passwords into `Weak`, `Medium`, or `Strong`
  - Prints actionable suggestions to strengthen the password
- **Secure Random Password Generator (`secrets`)**:
  - Generates randomized passwords of user-selected length (`8–128`)
  - Guarantees inclusion of uppercase, lowercase, digits, and special symbols
- **Cryptographic Hashing Demo (`hashlib`)**:
  - Outputs the SHA-256 hex digest of the evaluated or generated password

## Usage

### Interactive Mode

```powershell
python password_analyzer.py
```

### Non-Interactive CLI Flags

Analyze a password:

```powershell
python password_analyzer.py --analyze "MyPass123"
```

Generate a 16-character strong password:

```powershell
python password_analyzer.py --generate --length 16
```

## Running Tests

```powershell
python -m unittest discover -s tests -v
```
