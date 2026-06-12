"""Simple SQLite-backed password reuse checker.

Stores per-password PBKDF2-SHA256 derived key with a random salt.
"""
from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
import time
from typing import Tuple


def init_db(db_path: str) -> None:
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS passwords (
            id INTEGER PRIMARY KEY,
            salt TEXT NOT NULL,
            hash TEXT NOT NULL,
            iterations INTEGER NOT NULL,
            created_at INTEGER NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()


def _derive(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)


def store_password(db_path: str, password: str, iterations: int = 100_000) -> None:
    salt = secrets.token_bytes(16)
    key = _derive(password, salt, iterations)
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO passwords (salt, hash, iterations, created_at) VALUES (?, ?, ?, ?)",
        (salt.hex(), key.hex(), iterations, int(time.time())),
    )
    conn.commit()
    conn.close()


def is_password_reused(db_path: str, password: str) -> bool:
    if not os.path.exists(db_path):
        return False
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute("SELECT salt, hash, iterations FROM passwords")
    rows = cur.fetchall()
    conn.close()
    for salt_hex, hash_hex, iterations in rows:
        salt = bytes.fromhex(salt_hex)
        derived = _derive(password, salt, int(iterations)).hex()
        if secrets.compare_digest(derived, hash_hex):
            return True
    return False
