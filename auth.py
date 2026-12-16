"""Passwords and the signed-in session."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3

import streamlit as st

import db

ITERATIONS = 200_000


def hash_password(password: str) -> str:
    """Salted PBKDF2-HMAC-SHA256. The salt and iteration count travel with the hash."""
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), ITERATIONS).hex()
    return f"pbkdf2_sha256${ITERATIONS}${salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    _, iterations, salt, digest = stored.split("$")
    calculated = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), int(iterations)).hex()
    return hmac.compare_digest(calculated, digest)


def create_user(conn: sqlite3.Connection, actor: dict, username: str, full_name: str, role: str, password: str,
                email: str | None = None) -> int:
    cur = conn.execute(
        "INSERT INTO app_user (username, full_name, role, email, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (username.strip().lower(), full_name.strip(), role, email, hash_password(password), db.now()),
    )
    conn.commit()
    db.audit(conn, actor, "user.created", username=username, role=role)
    return cur.lastrowid


def login(conn: sqlite3.Connection, username: str, password: str) -> dict | None:
    row = conn.execute(
        "SELECT * FROM app_user WHERE username = ? AND is_active = 1", (username.strip().lower(),)
    ).fetchone()
    if row is None:
        return None
    user = dict(row)
    stored = user.pop("password_hash")
    return user if verify_password(password, stored) else None


def current_user() -> dict | None:
    return st.session_state.get("user")


def sign_out() -> None:
    st.session_state.pop("user", None)
