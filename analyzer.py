"""Password Strength Analyzer

Usage (CLI):
  python analyzer.py analyze <password>
  python analyzer.py suggest [--type passphrase|random] [--length N]
  python analyzer.py db-init <db_path>
  python analyzer.py db-store <db_path> <password>
  python analyzer.py db-check <db_path> <password>

This tool scores passwords on length, character variety, entropy estimate,
and checks against a small list of common passwords. It can also suggest
stronger passwords (random or passphrase) and optionally check/store
password hashes in a local SQLite DB to prevent reuse.
"""
from __future__ import annotations

import argparse
import getpass
import math
import os
import secrets
import sqlite3
import string
import time
from typing import Dict, List, Tuple

from db import init_db, is_password_reused, store_password


# Small sample of very common passwords for quick checks.
COMMON_PASSWORDS = {
    "123456",
    "password",
    "123456789",
    "12345678",
    "qwerty",
    "abc123",
    "football",
}


def char_sets_used(pw: str) -> int:
    sets = 0
    if any(c.islower() for c in pw):
        sets |= 1
    if any(c.isupper() for c in pw):
        sets |= 2
    if any(c.isdigit() for c in pw):
        sets |= 4
    if any(c in string.punctuation for c in pw):
        sets |= 8
    return bin(sets).count("1")


def estimate_entropy_bits(pw: str) -> float:
    # Estimate charset size based on character classes present.
    charset = 0
    if any(c.islower() for c in pw):
        charset += 26
    if any(c.isupper() for c in pw):
        charset += 26
    if any(c.isdigit() for c in pw):
        charset += 10
    if any(c in string.punctuation for c in pw):
        # approximate punctuation set
        charset += len(string.punctuation)
    if charset == 0:
        return 0.0
    return len(pw) * math.log2(charset)


def score_password(pw: str) -> Dict[str, object]:
    length = len(pw)
    variety = char_sets_used(pw)
    entropy = estimate_entropy_bits(pw)

    score = 0
    reasons: List[str] = []

    # Length scoring
    if length >= 12:
        score += 30
    elif length >= 8:
        score += 10
        reasons.append("consider length >= 12 for stronger passwords")
    else:
        reasons.append("too short; use at least 8-12 characters")

    # Variety scoring
    score += variety * 10
    if variety < 2:
        reasons.append("use a mix of upper/lower/digits/symbols")

    # Entropy scoring
    if entropy >= 60:
        score += 40
    elif entropy >= 40:
        score += 20
    else:
        reasons.append("low estimated entropy")

    # Common password check
    lowered = pw.lower()
    if lowered in COMMON_PASSWORDS:
        score = max(0, score - 50)
        reasons.append("matches a common password")
    else:
        # substrings check
        for c in COMMON_PASSWORDS:
            if c in lowered:
                reasons.append(f"contains common substring '{c}'")
                score = max(0, score - 20)
                break

    # Normalize score to 0-100
    score = max(0, min(100, score))

    if score < 30:
        label = "weak"
    elif score < 60:
        label = "moderate"
    elif score < 80:
        label = "strong"
    else:
        label = "very strong"

    return {
        "password": pw,
        "length": length,
        "variety_classes": variety,
        "entropy_bits": round(entropy, 1),
        "score": score,
        "label": label,
        "reasons": reasons,
    }


def generate_random_password(length: int = 16) -> str:
    alphabet = string.ascii_letters + string.digits + string.punctuation
    return "".join(secrets.choice(alphabet) for _ in range(length))


SAMPLE_WORDS = [
    "correct",
    "horse",
    "battery",
    "staple",
    "orange",
    "island",
    "river",
    "mountain",
    "paper",
    "guitar",
]


def generate_passphrase(words: int = 4, sep: str = "-") -> str:
    return sep.join(secrets.choice(SAMPLE_WORDS) for _ in range(words))


def suggest_alternatives(pw: str, count: int = 3) -> List[str]:
    suggestions: List[str] = []
    # If too short or low variety, propose a random strong and a passphrase
    suggestions.append(generate_random_password(16))
    suggestions.append(generate_passphrase(4))
    # a tweak of original with added symbol+digits
    tweak = pw + "!" + secrets.choice(string.digits)
    suggestions.append(tweak)
    return suggestions[:count]


def cli() -> None:
    parser = argparse.ArgumentParser(description="Password Strength Analyzer")
    sub = parser.add_subparsers(dest="cmd")

    p_analyze = sub.add_parser("analyze")
    p_analyze.add_argument("password")

    p_suggest = sub.add_parser("suggest")
    p_suggest.add_argument("--type", choices=["passphrase", "random"], default="random")
    p_suggest.add_argument("--length", type=int, default=16)

    p_db_init = sub.add_parser("db-init")
    p_db_init.add_argument("db_path")

    p_db_store = sub.add_parser("db-store")
    p_db_store.add_argument("db_path")
    p_db_store.add_argument("password")

    p_db_check = sub.add_parser("db-check")
    p_db_check.add_argument("db_path")
    p_db_check.add_argument("password")

    p_verify = sub.add_parser("verify")
    p_verify.add_argument("--db", dest="db_path", help="path to reuse DB (optional)")
    p_verify.add_argument("--store", action="store_true", help="store password hash in DB if not reused")

    args = parser.parse_args()

    if args.cmd == "analyze":
        res = score_password(args.password)
        print(f"Label: {res['label']}  Score: {res['score']}/100")
        print(f"Length: {res['length']}  Classes: {res['variety_classes']}  Entropy: {res['entropy_bits']} bits")
        if res["reasons"]:
            print("Suggestions:")
            for r in res["reasons"]:
                print(" -", r)
        print("Suggested stronger passwords:")
        for s in suggest_alternatives(args.password):
            print(" -", s)

    elif args.cmd == "suggest":
        if args.type == "random":
            print(generate_random_password(args.length))
        else:
            print(generate_passphrase(4))

    elif args.cmd == "db-init":
        init_db(args.db_path)
        print("Initialized DB:", args.db_path)

    elif args.cmd == "db-store":
        init_db(args.db_path)
        store_password(args.db_path, args.password)
        print("Stored password hash in DB")

    elif args.cmd == "db-check":
        if not os.path.exists(args.db_path):
            print("DB not found. Initialize first with db-init")
            return
        reused = is_password_reused(args.db_path, args.password)
        print("Reused:" if reused else "Not reused")

    elif args.cmd == "verify":
        # securely prompt for password and optional confirmation
        pw = getpass.getpass("Enter password: ")
        pw2 = getpass.getpass("Re-enter password to verify: ")
        if pw != pw2:
            print("Passwords do not match. Aborting.")
            return

        res = score_password(pw)
        print(f"Label: {res['label']}  Score: {res['score']}/100")
        print(f"Length: {res['length']}  Classes: {res['variety_classes']}  Entropy: {res['entropy_bits']} bits")
        if res["reasons"]:
            print("Suggestions:")
            for r in res["reasons"]:
                print(" -", r)

        if args.db_path:
            if not os.path.exists(args.db_path):
                print("DB not found. Initialize first with db-init")
            else:
                reused = is_password_reused(args.db_path, pw)
                print("Password reuse check: Reused" if reused else "Password reuse check: Not reused")
                if args.store and not reused:
                    init_db(args.db_path)
                    store_password(args.db_path, pw)
                    print("Stored password hash in DB")
        else:
            if args.store:
                print("No DB path provided; cannot store password.")

    else:
        parser.print_help()


if __name__ == "__main__":
    cli()
