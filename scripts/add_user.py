"""Створення ключа API для нового користувача: виводить ключ (один раз) і рядок для config/users.yaml."""

from __future__ import annotations

import argparse
import hashlib
import secrets

ap = argparse.ArgumentParser()
ap.add_argument("user_id")
ap.add_argument("name")
ap.add_argument("role")
a = ap.parse_args()
key = f"gwk-{a.role}-{secrets.token_hex(12)}"
print("Ключ API (збережіть, повторно не показується):", key)
print(f"  - {{id: {a.user_id}, name: {a.name}, role: {a.role}, "
      f"api_key_sha256: {hashlib.sha256(key.encode()).hexdigest()}}}")
