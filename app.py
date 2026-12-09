from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import math
import os
import re
import secrets
import struct
import threading
import time
import urllib.parse
import urllib.request
import zlib
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

import psycopg
from psycopg.rows import dict_row
import telebot
from telebot import types

# -----------------------------
# Конфигурация из Environment
# -----------------------------
BOT_TOKEN = os.environ.get("BOT_TOKEN", "").strip()
if not BOT_TOKEN:
    raise RuntimeError("Не задана переменная окружения BOT_TOKEN")

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
if not DATABASE_URL:
    raise RuntimeError("Не задана переменная окружения DATABASE_URL")

PORT = int(os.environ.get("PORT", "10000"))
MSK_TZ = timezone(timedelta(hours=3))

def _resolve_public_url() -> str:
    for env_k in ("RENDER_EXTERNAL_URL", "PUBLIC_URL", "WEB_APP_URL", "RAILWAY_PUBLIC_DOMAIN"):
        val = os.environ.get(env_k, "").strip().rstrip("/")
        if val:
            if not val.startswith(("http://", "https://")):
                val = "https://" + val
            return val
    fly_app = os.environ.get("FLY_APP_NAME", "").strip()
    if fly_app:
        return f"https://{fly_app}.fly.dev"
    return ""

PUBLIC_URL = _resolve_public_url()
DEFAULT_ADMIN_WALLET = "UQAHJCUpqxg3b34QAGBuVLWA2UR9sc7FmJxkr_ueGuP7Hqzi"
SANDBOX_WALLET_ADDR = "0:53414e44424f5800000000000000000000000000000000000000000000000001"
SANDBOX_SENDER_ADDR = "0:746573745f73656e646572000000000000000000000000000000000000000002"
DEFAULT_10D_RUB = 89.0
DEFAULT_30D_RUB = 199.0
DEFAULT_GRAM_RUB_RATE = 350.0
DEFAULT_COINS_PER_RUB = 1.5
MIN_TEST_RUB = 0.01
NANO_PER_GRAM = 1_000_000_000
GRAM_WALLET_PLAY_STORE = "https://play.google.com/store/apps/details?id=io.gramwallet.app"
GRAM_WALLET_DOWNLOAD_HUB = "https://gramwallet.io"

ROLE_SUPER_ADMIN = "SUPER_ADMIN"
ROLE_MODERATOR = "MODERATOR"
ROLE_USER = "USER"

ALL_PERMISSIONS: dict[str, str] = {
    "view_stats": "Просмотр доходов и статистики",
    "view_users": "Просмотр пользователей бота и истории ⭐",
    "view_orders": "Просмотр списка всех заказов Stars",
    "send_dm": "Отправка личных сообщений в бота",
    "send_broadcast": "Массовая рассылка всем пользователям бота",
    "manage_orders": "Отмена активных (PENDING) заказов",
}

bot = telebot.TeleBot(BOT_TOKEN, parse_mode=None)
user_states: dict[int, dict[str, Any]] = {}
state_lock = threading.Lock()


def now_ms() -> int:
    return int(time.time() * 1000)


def fmt_msk(epoch_ms: int | None) -> str:
    if not epoch_ms:
        return "—"
    dt = datetime.fromtimestamp(epoch_ms / 1000.0, tz=MSK_TZ)
    return dt.strftime("%d.%m.%Y %H:%M:%S МСК")


def now_msk_alert_str() -> str:
    dt = datetime.fromtimestamp(time.time(), tz=MSK_TZ)
    return dt.strftime("%d.%m.%Y в %H:%M:%S МСК")


def db_connect() -> psycopg.Connection:
    return psycopg.connect(
        DATABASE_URL,
        connect_timeout=12,
        row_factory=dict_row,
    )


def hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else os.urandom(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=16384,
        r=8,
        p=1,
        maxmem=32 * 1024 * 1024,
    )
    return salt.hex(), digest.hex()


def verify_password(password: str, salt_hex: str, expected_hash_hex: str) -> bool:
    _, calc = hash_password(password, salt_hex)
    return hmac.compare_digest(calc, expected_hash_hex)


def hash_gdz_password_pbkdf2(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
    return f"pbkdf2_sha256${salt.hex()}${dk.hex()}"


def verify_gdz_password(password: str, stored_hash: str) -> bool:
    clean = (stored_hash or "").strip()
    if not clean:
        return False
    if clean.startswith("pbkdf2_sha256$"):
        parts = clean.split("$")
        if len(parts) != 3:
            return False
        try:
            salt = bytes.fromhex(parts[1])
            expected = parts[2].lower()
            dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000).hex()
            return hmac.compare_digest(dk, expected)
        except Exception:
            return False
    if clean.startswith("sha256$"):
        expected = clean[7:].lower()
        calc = hashlib.sha256(password.encode("utf-8")).hexdigest().lower()
        return hmac.compare_digest(calc, expected)
    return hmac.compare_digest(clean, password)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def safe_json_dict(raw: Any) -> dict[str, bool]:
    if isinstance(raw, dict):
        return {k: bool(v) for k, v in raw.items() if k in ALL_PERMISSIONS}
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return {k: bool(v) for k, v in parsed.items() if k in ALL_PERMISSIONS}
        except Exception:
            pass
    return {}


def init_bot_tables() -> None:
    with db_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS banka_bot_users (
                    tg_user_id BIGINT PRIMARY KEY,
                    tg_username VARCHAR(120) DEFAULT '',
                    first_name VARCHAR(160) DEFAULT '',
                    last_name VARCHAR(160) DEFAULT '',
                    linked_gdz_uid INT DEFAULT 0,
                    linked_gdz_login VARCHAR(120) DEFAULT '',
                    first_seen_ms BIGINT NOT NULL DEFAULT 0,
                    last_seen_ms BIGINT NOT NULL DEFAULT 0
                );
                ALTER TABLE banka_bot_users ADD COLUMN IF NOT EXISTS tg_username VARCHAR(120) DEFAULT '';
                ALTER TABLE banka_bot_users ADD COLUMN IF NOT EXISTS first_name VARCHAR(160) DEFAULT '';
                ALTER TABLE banka_bot_users ADD COLUMN IF NOT EXISTS last_name VARCHAR(160) DEFAULT '';
                ALTER TABLE banka_bot_users ADD COLUMN IF NOT EXISTS linked_gdz_uid INT DEFAULT 0;
                ALTER TABLE banka_bot_users ADD COLUMN IF NOT EXISTS linked_gdz_login VARCHAR(120) DEFAULT '';
                ALTER TABLE banka_bot_users ADD COLUMN IF NOT EXISTS first_seen_ms BIGINT NOT NULL DEFAULT 0;
                ALTER TABLE banka_bot_users ADD COLUMN IF NOT EXISTS last_seen_ms BIGINT NOT NULL DEFAULT 0;
                ALTER TABLE banka_bot_users ADD COLUMN IF NOT EXISTS gdz_user_id INT DEFAULT 0;
                ALTER TABLE banka_bot_users ADD COLUMN IF NOT EXISTS gdz_login VARCHAR(120) DEFAULT '';
                ALTER TABLE banka_bot_users ADD COLUMN IF NOT EXISTS tg_first_name VARCHAR(160) DEFAULT '';
                ALTER TABLE banka_bot_users ADD COLUMN IF NOT EXISTS tg_last_name VARCHAR(160) DEFAULT '';
                ALTER TABLE banka_bot_users ADD COLUMN IF NOT EXISTS is_blocked BOOLEAN DEFAULT FALSE;
                ALTER TABLE banka_bot_users ADD COLUMN IF NOT EXISTS last_active_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;
                CREATE INDEX IF NOT EXISTS idx_bot_users_seen
                    ON banka_bot_users (last_seen_ms DESC);

                CREATE TABLE IF NOT EXISTS banka_stars_invoices (
                    invoice_uid SERIAL PRIMARY KEY,
                    order_uid INT NOT NULL,
                    chat_id BIGINT NOT NULL,
                    message_id BIGINT NOT NULL,
                    cleaned_flag BOOLEAN DEFAULT FALSE,
                    created_ms BIGINT NOT NULL DEFAULT 0
                );
                ALTER TABLE banka_stars_invoices ADD COLUMN IF NOT EXISTS cleaned_flag BOOLEAN DEFAULT FALSE;
                ALTER TABLE banka_stars_invoices ADD COLUMN IF NOT EXISTS created_ms BIGINT NOT NULL DEFAULT 0;
                CREATE INDEX IF NOT EXISTS idx_stars_inv_clean
                    ON banka_stars_invoices (cleaned_flag, order_uid);

                CREATE TABLE IF NOT EXISTS banka_bot_web_admins (
                    web_uid SERIAL PRIMARY KEY,
                    login VARCHAR(80) UNIQUE NOT NULL,
                    display_name VARCHAR(120) DEFAULT '',
                    pwd_salt VARCHAR(64) NOT NULL,
                    pwd_hash VARCHAR(256) NOT NULL,
                    role VARCHAR(24) NOT NULL DEFAULT 'USER',
                    perms_json TEXT NOT NULL DEFAULT '{}',
                    created_ms BIGINT NOT NULL DEFAULT 0,
                    last_login_ms BIGINT DEFAULT 0
                );
                ALTER TABLE banka_bot_web_admins ADD COLUMN IF NOT EXISTS display_name VARCHAR(120) DEFAULT '';
                ALTER TABLE banka_bot_web_admins ADD COLUMN IF NOT EXISTS role VARCHAR(24) NOT NULL DEFAULT 'USER';
                ALTER TABLE banka_bot_web_admins ADD COLUMN IF NOT EXISTS perms_json TEXT NOT NULL DEFAULT '{}';
                ALTER TABLE banka_bot_web_admins ADD COLUMN IF NOT EXISTS created_ms BIGINT NOT NULL DEFAULT 0;
                ALTER TABLE banka_bot_web_admins ADD COLUMN IF NOT EXISTS last_login_ms BIGINT DEFAULT 0;

                CREATE TABLE IF NOT EXISTS banka_bot_web_sessions (
                    token_hash VARCHAR(128) PRIMARY KEY,
                    web_uid INT NOT NULL REFERENCES banka_bot_web_admins(web_uid) ON DELETE CASCADE,
                    created_ms BIGINT NOT NULL,
                    expires_ms BIGINT NOT NULL
                );
                ALTER TABLE banka_bot_web_sessions ADD COLUMN IF NOT EXISTS expires_ms BIGINT NOT NULL DEFAULT 0;
                CREATE INDEX IF NOT EXISTS idx_web_sess_exp
                    ON banka_bot_web_sessions (expires_ms);

                CREATE TABLE IF NOT EXISTS banka_bot_messages_log (
                    log_uid SERIAL PRIMARY KEY,
                    sender_web_uid INT NOT NULL,
                    sender_login VARCHAR(80) NOT NULL,
                    kind VARCHAR(24) NOT NULL,
                    target_tg_user_id BIGINT DEFAULT 0,
                    message_text TEXT NOT NULL,
                    sent_count INT DEFAULT 0,
                    failed_count INT DEFAULT 0,
                    created_ms BIGINT NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS banka_tg_auth_requests (
                    req_uid SERIAL PRIMARY KEY,
                    token VARCHAR(64) UNIQUE NOT NULL,
                    code1 VARCHAR(12) NOT NULL,
                    code2 VARCHAR(12) NOT NULL,
                    mode VARCHAR(24) NOT NULL DEFAULT 'AUTO',
                    pending_login VARCHAR(100) DEFAULT '',
                    pending_pass VARCHAR(255) DEFAULT '',
                    pending_first VARCHAR(100) DEFAULT '',
                    pending_last VARCHAR(100) DEFAULT '',
                    pending_class VARCHAR(50) DEFAULT '',
                    device_model VARCHAR(160) DEFAULT '',
                    source_app VARCHAR(24) DEFAULT 'APK',
                    status_tag VARCHAR(24) NOT NULL DEFAULT 'PENDING',
                    tg_user_id BIGINT DEFAULT 0,
                    tg_username VARCHAR(120) DEFAULT '',
                    gdz_user_id INT DEFAULT 0,
                    gdz_login VARCHAR(100) DEFAULT '',
                    created_ms BIGINT NOT NULL,
                    resolved_at TIMESTAMP NULL,
                    created_stamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                ALTER TABLE banka_tg_auth_requests ADD COLUMN IF NOT EXISTS device_model VARCHAR(160) DEFAULT '';
                ALTER TABLE banka_tg_auth_requests ADD COLUMN IF NOT EXISTS source_app VARCHAR(24) DEFAULT 'APK';
                ALTER TABLE banka_tg_auth_requests ADD COLUMN IF NOT EXISTS tg_user_id BIGINT DEFAULT 0;
                ALTER TABLE banka_tg_auth_requests ADD COLUMN IF NOT EXISTS tg_username VARCHAR(120) DEFAULT '';
                ALTER TABLE banka_tg_auth_requests ADD COLUMN IF NOT EXISTS gdz_user_id INT DEFAULT 0;
                ALTER TABLE banka_tg_auth_requests ADD COLUMN IF NOT EXISTS gdz_login VARCHAR(100) DEFAULT '';
                ALTER TABLE banka_tg_auth_requests ADD COLUMN IF NOT EXISTS resolved_at TIMESTAMP NULL;
                ALTER TABLE banka_tg_auth_requests ADD COLUMN IF NOT EXISTS push_sent BOOLEAN DEFAULT FALSE;

                CREATE TABLE IF NOT EXISTS banka_tg_login_alerts (
                    alert_uid SERIAL PRIMARY KEY,
                    user_uid INT NOT NULL,
                    tg_user_id BIGINT NOT NULL,
                    user_login VARCHAR(100) DEFAULT '',
                    event_kind VARCHAR(32) NOT NULL DEFAULT 'ВХОД',
                    device_model VARCHAR(160) DEFAULT '',
                    source_app VARCHAR(24) DEFAULT 'APK',
                    event_time_msk VARCHAR(64) NOT NULL DEFAULT '',
                    status_tag VARCHAR(20) NOT NULL DEFAULT 'PENDING',
                    created_stamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    sent_stamp TIMESTAMP NULL
                );
                CREATE INDEX IF NOT EXISTS idx_banka_tg_login_alerts_pending
                    ON banka_tg_login_alerts (status_tag, alert_uid ASC);

                DO $$
                BEGIN
                    IF to_regclass('banka_profiles_vault') IS NOT NULL THEN
                        ALTER TABLE banka_profiles_vault ADD COLUMN IF NOT EXISTS tg_user_id BIGINT NULL;
                        CREATE INDEX IF NOT EXISTS idx_banka_profiles_tg ON banka_profiles_vault (tg_user_id);
                    END IF;
                    IF to_regclass('banka_system_config') IS NOT NULL THEN
                        ALTER TABLE banka_system_config ADD COLUMN IF NOT EXISTS tg_auth_disabled_apk BOOLEAN DEFAULT FALSE;
                        ALTER TABLE banka_system_config ADD COLUMN IF NOT EXISTS tg_auth_disabled_miniapp BOOLEAN DEFAULT FALSE;
                        ALTER TABLE banka_system_config ADD COLUMN IF NOT EXISTS pay_coins_disabled_apk BOOLEAN DEFAULT FALSE;
                        ALTER TABLE banka_system_config ADD COLUMN IF NOT EXISTS pay_coins_disabled_tg BOOLEAN DEFAULT FALSE;
                        ALTER TABLE banka_system_config ADD COLUMN IF NOT EXISTS pay_gram_disabled_apk BOOLEAN DEFAULT FALSE;
                        ALTER TABLE banka_system_config ADD COLUMN IF NOT EXISTS pay_gram_disabled_tg BOOLEAN DEFAULT FALSE;
                        ALTER TABLE banka_system_config ADD COLUMN IF NOT EXISTS pay_stars_disabled_apk BOOLEAN DEFAULT FALSE;
                        ALTER TABLE banka_system_config ADD COLUMN IF NOT EXISTS pay_stars_disabled_tg BOOLEAN DEFAULT FALSE;
                    END IF;
                    IF to_regclass('public.banka_profiles_vault') IS NOT NULL THEN
                        ALTER TABLE banka_profiles_vault ADD COLUMN IF NOT EXISTS notify_support_app BOOLEAN DEFAULT TRUE;
                        ALTER TABLE banka_profiles_vault ADD COLUMN IF NOT EXISTS notify_chats_app BOOLEAN DEFAULT TRUE;
                        ALTER TABLE banka_profiles_vault ADD COLUMN IF NOT EXISTS notify_support_tg BOOLEAN DEFAULT TRUE;
                        ALTER TABLE banka_profiles_vault ADD COLUMN IF NOT EXISTS notify_chats_tg BOOLEAN DEFAULT TRUE;
                    END IF;
                END $$;

                CREATE TABLE IF NOT EXISTS banka_bot_notify_state (
                    state_key VARCHAR(64) PRIMARY KEY,
                    last_id BIGINT NOT NULL DEFAULT 0,
                    payload_json TEXT DEFAULT ''
                );
                ALTER TABLE banka_bot_notify_state ADD COLUMN IF NOT EXISTS payload_json TEXT DEFAULT '';
                """
            )


def upsert_bot_user(
    tg_user: types.User | None,
    linked_uid: int | None = None,
    linked_login: str | None = None,
    bind_verified: bool = False,
) -> None:
    if tg_user is None:
        return
    ts = now_ms()
    uname = (tg_user.username or "").strip().lstrip("@")[:120]
    fname = (tg_user.first_name or "").strip()[:160]
    lname = (tg_user.last_name or "").strip()[:160]
    l_uid = int(linked_uid) if linked_uid and linked_uid > 0 else 0
    l_login = (linked_login or "").strip()[:120]
    v_uid = l_uid if bind_verified and l_uid > 0 else 0
    v_login = l_login if bind_verified and l_uid > 0 else ""
    try:
        with db_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO banka_bot_users (
                        tg_user_id, tg_username, first_name, last_name,
                        tg_first_name, tg_last_name,
                        linked_gdz_uid, linked_gdz_login,
                        gdz_user_id, gdz_login,
                        first_seen_ms, last_seen_ms, last_active_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
                    ON CONFLICT (tg_user_id) DO UPDATE SET
                        tg_username = CASE WHEN EXCLUDED.tg_username <> '' THEN EXCLUDED.tg_username ELSE banka_bot_users.tg_username END,
                        first_name = CASE WHEN EXCLUDED.first_name <> '' THEN EXCLUDED.first_name ELSE banka_bot_users.first_name END,
                        last_name = CASE WHEN EXCLUDED.last_name <> '' THEN EXCLUDED.last_name ELSE banka_bot_users.last_name END,
                        tg_first_name = CASE WHEN EXCLUDED.tg_first_name <> '' THEN EXCLUDED.tg_first_name ELSE banka_bot_users.tg_first_name END,
                        tg_last_name = CASE WHEN EXCLUDED.tg_last_name <> '' THEN EXCLUDED.tg_last_name ELSE banka_bot_users.tg_last_name END,
                        linked_gdz_uid = CASE WHEN EXCLUDED.linked_gdz_uid > 0 THEN EXCLUDED.linked_gdz_uid ELSE banka_bot_users.linked_gdz_uid END,
                        linked_gdz_login = CASE WHEN EXCLUDED.linked_gdz_login <> '' THEN EXCLUDED.linked_gdz_login ELSE banka_bot_users.linked_gdz_login END,
                        gdz_user_id = CASE WHEN EXCLUDED.gdz_user_id > 0 THEN EXCLUDED.gdz_user_id ELSE banka_bot_users.gdz_user_id END,
                        gdz_login = CASE WHEN EXCLUDED.gdz_login <> '' THEN EXCLUDED.gdz_login ELSE banka_bot_users.gdz_login END,
                        last_seen_ms = EXCLUDED.last_seen_ms,
                        last_active_at = CURRENT_TIMESTAMP;
                    """,
                    (tg_user.id, uname, fname, lname, fname, lname, l_uid, l_login, v_uid, v_login, ts, ts),
                )
    except Exception:
        pass


def random_guard_code(cur: psycopg.Cursor) -> str:
    for _ in range(25):
        code = str(100000 + secrets.randbelow(900000))
        cur.execute("SELECT 1 FROM banka_profiles_vault WHERE guard_code = %s LIMIT 1;", (code,))
        if cur.fetchone() is None:
            return code
    return str(100000 + secrets.randbelow(900000))


def random_referral_code(cur: psycopg.Cursor) -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    for _ in range(25):
        code = "".join(secrets.choice(alphabet) for _ in range(7))
        cur.execute("SELECT 1 FROM banka_profiles_vault WHERE referral_code = %s LIMIT 1;", (code,))
        if cur.fetchone() is None:
            return code
    return "".join(secrets.choice(alphabet) for _ in range(7))


def find_or_create_gdz_user_for_tg(cur: psycopg.Cursor, tg_user: types.User) -> tuple[dict[str, Any], bool]:
    tg_uid = int(tg_user.id)
    uname = (tg_user.username or "").strip().lstrip("@")
    fname = (tg_user.first_name or "").strip() or "Ученик"
    lname = (tg_user.last_name or "").strip() or "GDZgo"

    cur.execute(
        """
        SELECT rec_uid, entry_tag, title_first, title_last,
               COALESCE(ban_flag, FALSE) AS ban_flag,
               COALESCE(vip_flag, FALSE) AS vip_flag,
               COALESCE(vault_tokens, 0) AS vault_tokens
        FROM banka_profiles_vault
        WHERE tg_user_id = %s
        ORDER BY CASE WHEN LEFT(LOWER(entry_tag), 3) = 'tg_' THEN 1 ELSE 0 END ASC, rec_uid ASC
        LIMIT 1;
        """,
        (tg_uid,),
    )
    existing = cur.fetchone()
    if existing:
        return existing, False

    base_login = f"tg_{tg_uid}"
    cur.execute(
        """
        SELECT rec_uid, entry_tag, title_first, title_last,
               COALESCE(ban_flag, FALSE) AS ban_flag,
               COALESCE(vip_flag, FALSE) AS vip_flag,
               COALESCE(vault_tokens, 0) AS vault_tokens
        FROM banka_profiles_vault
        WHERE LOWER(entry_tag) = LOWER(%s)
        LIMIT 1;
        """,
        (base_login,),
    )
    by_login = cur.fetchone()
    if by_login:
        cur.execute(
            "UPDATE banka_profiles_vault SET tg_user_id = %s WHERE rec_uid = %s;",
            (tg_uid, int(by_login["rec_uid"])),
        )
        return by_login, False

    pwd_hash = hash_gdz_password_pbkdf2(secrets.token_hex(16))
    gcode = random_guard_code(cur)
    rcode = random_referral_code(cur)
    cur.execute(
        """
        INSERT INTO banka_profiles_vault (
            entry_tag, cipher_key, title_first, title_last, cohort_code, rank_badge,
            vip_flag, vault_tokens, guard_code, referral_code, chat_username,
            tg_user_id, online_flag, last_seen_at
        )
        VALUES (%s, %s, %s, %s, '9А', 'STUDENT', FALSE, 5, %s, %s, %s, %s, TRUE, CURRENT_TIMESTAMP)
        RETURNING rec_uid, entry_tag, title_first, title_last,
                  COALESCE(ban_flag, FALSE) AS ban_flag,
                  COALESCE(vip_flag, FALSE) AS vip_flag,
                  COALESCE(vault_tokens, 0) AS vault_tokens;
        """,
        (base_login, pwd_hash, fname[:80], lname[:80], gcode, rcode, uname[:60], tg_uid),
    )
    new_row = cur.fetchone()
    if not new_row:
        raise RuntimeError("Не удалось создать профиль GDZgo")
    return new_row, True


def queue_login_alert_in_tx(
    cur: psycopg.Cursor,
    user_uid: int,
    user_login: str,
    event_kind: str = "ВХОД",
    device_model: str = "",
    source_app: str = "APK",
    tg_user_id: int | None = None,
) -> None:
    try:
        resolved_tg = int(tg_user_id or 0)
        if resolved_tg <= 0:
            cur.execute(
                """
                SELECT COALESCE(
                    NULLIF(p.tg_user_id, 0),
                    (SELECT b.tg_user_id FROM banka_bot_users b
                     WHERE COALESCE(NULLIF(b.gdz_user_id, 0), b.linked_gdz_uid, 0) = p.rec_uid
                       AND COALESCE(b.is_blocked, FALSE) = FALSE
                     ORDER BY b.last_seen_ms DESC LIMIT 1),
                    0
                ) AS resolved_tg
                FROM banka_profiles_vault p
                WHERE p.rec_uid = %s
                LIMIT 1;
                """,
                (user_uid,),
            )
            row = cur.fetchone()
            resolved_tg = int((row or {}).get("resolved_tg") or 0)
        if resolved_tg <= 0:
            return
        cur.execute(
            """
            INSERT INTO banka_tg_login_alerts (
                user_uid, tg_user_id, user_login, event_kind, device_model, source_app, event_time_msk, status_tag
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, 'PENDING');
            """,
            (
                int(user_uid),
                resolved_tg,
                (user_login or "")[:95],
                (event_kind or "ВХОД")[:30],
                (device_model or "Устройство")[:155],
                (source_app or "APK")[:20],
                now_msk_alert_str()[:60],
            ),
        )
    except Exception:
        pass


def get_runtime_pricing() -> dict[str, Any]:
    with db_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT COALESCE(stars_10d_price, 50) AS stars_10d_price,
                       COALESCE(stars_30d_price, 100) AS stars_30d_price,
                       COALESCE(coins_per_star, 5.0) AS coins_per_star,
                       COALESCE(prem_discount_pct, 0) AS prem_discount_pct
                FROM banka_system_config
                WHERE cfg_uid = 1;
                """
            )
            row = cur.fetchone() or {}
    raw10 = max(1, int(row.get("stars_10d_price") or 50))
    raw30 = max(1, int(row.get("stars_30d_price") or 100))
    disc = max(0, min(99, int(row.get("prem_discount_pct") or 0)))
    rate = float(row.get("coins_per_star") or 5.0)
    if rate <= 0:
        rate = 5.0
    eff10 = max(1, int(math.ceil(raw10 * (100 - disc) / 100.0)))
    eff30 = max(1, int(math.ceil(raw30 * (100 - disc) / 100.0)))
    return {
        "stars_10d": eff10,
        "stars_30d": eff30,
        "coins_per_star": rate,
        "discount_pct": disc,
    }


def get_feature_flags(cur: psycopg.Cursor | None = None) -> dict[str, bool]:
    defaults = {
        "tg_auth_disabled_apk": False,
        "tg_auth_disabled_miniapp": False,
        "pay_coins_disabled_apk": False,
        "pay_coins_disabled_tg": False,
        "pay_gram_disabled_apk": False,
        "pay_gram_disabled_tg": False,
        "pay_stars_disabled_apk": False,
        "pay_stars_disabled_tg": False,
    }
    sql = """
        SELECT COALESCE(tg_auth_disabled_apk, FALSE) AS tg_auth_disabled_apk,
               COALESCE(tg_auth_disabled_miniapp, FALSE) AS tg_auth_disabled_miniapp,
               COALESCE(pay_coins_disabled_apk, FALSE) AS pay_coins_disabled_apk,
               COALESCE(pay_coins_disabled_tg, FALSE) AS pay_coins_disabled_tg,
               COALESCE(pay_gram_disabled_apk, FALSE) AS pay_gram_disabled_apk,
               COALESCE(pay_gram_disabled_tg, FALSE) AS pay_gram_disabled_tg,
               COALESCE(pay_stars_disabled_apk, FALSE) AS pay_stars_disabled_apk,
               COALESCE(pay_stars_disabled_tg, FALSE) AS pay_stars_disabled_tg
        FROM banka_system_config
        WHERE cfg_uid = 1;
    """
    try:
        if cur is not None:
            cur.execute(sql)
            row = cur.fetchone() or {}
        else:
            with db_connect() as conn:
                with conn.cursor() as c2:
                    c2.execute(sql)
                    row = c2.fetchone() or {}
        return {k: bool(row.get(k)) for k in defaults}
    except Exception:
        return defaults


def calc_discount_val(raw: float, discount_pct: int, floor_val: float = MIN_TEST_RUB) -> float:
    disc = max(0, min(99, int(discount_pct or 0)))
    return max(floor_val, float(raw) * (100 - disc) / 100.0)


def nano_from_gram(gram: float) -> int:
    return max(1, round(float(gram) * NANO_PER_GRAM))


def gram_str_from_nano(nano: int) -> str:
    s = f"{nano / NANO_PER_GRAM:.9f}".rstrip("0").rstrip(".")
    return s or "0"


def normalize_ton_addr_raw(addr: str) -> str:
    clean = (addr or "").strip()
    if not clean:
        return ""
    m = re.match(r"^(-?\d+):([0-9a-fA-F]{64})$", clean)
    if m:
        return f"{m.group(1)}:{m.group(2).lower()}"
    try:
        std = clean.replace("-", "+").replace("_", "/")
        pad = len(std) % 4
        if pad:
            std += "=" * (4 - pad)
        raw = base64.b64decode(std)
        if len(raw) != 36:
            return clean.lower()
        wc = int.from_bytes(raw[1:2], "big", signed=True)
        return f"{wc}:{raw[2:34].hex()}"
    except Exception:
        return clean.lower()


def is_same_ton_addr(a: str, b: str) -> bool:
    na = normalize_ton_addr_raw(a)
    nb = normalize_ton_addr_raw(b)
    return bool(na and na == nb)


def encode_ton_comment_boc(comment_text: str) -> str:
    txt = (comment_text or "").strip().encode("utf-8")[:123]
    cell_data = b"\x00\x00\x00\x00" + txt
    d1 = 0x00
    d2 = len(cell_data) * 2
    tot_cells_size = 2 + len(cell_data)
    boc = (
        b"\xb5\xee\x9c\x72"
        + bytes([0x01, 0x01, 0x01, 0x01, 0x00, tot_cells_size, 0x00, d1, d2])
        + cell_data
    )
    return base64.b64encode(boc).decode("ascii")


def sign_gram_order(order_uid: int) -> str:
    return hmac.new(BOT_TOKEN.encode("utf-8"), f"gram:{int(order_uid)}".encode("utf-8"), hashlib.sha256).hexdigest()[:24]


def verify_gram_order_sig(order_uid: int, sig: str) -> bool:
    if order_uid <= 0 or not sig:
        return False
    return hmac.compare_digest(sign_gram_order(order_uid), sig.strip())


def build_tiny_png_icon() -> bytes:
    w, h = 64, 64
    rows = []
    for y in range(h):
        row = bytearray([0])
        for x in range(w):
            dx = x - 31.5
            dy = y - 31.5
            dist = math.sqrt(dx * dx + dy * dy)
            if dist <= 29:
                row.extend((14, 165, 233, 255))
            else:
                row.extend((7, 10, 17, 255))
        rows.append(bytes(row))
    raw = b"".join(rows)

    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    idat = zlib.compress(raw, 9)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


TINY_PNG_ICON = build_tiny_png_icon()


def get_runtime_gram_pricing() -> dict[str, Any]:
    with db_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT COALESCE(prem_10d_rub, %s) AS prem_10d_rub,
                       COALESCE(prem_30d_rub, %s) AS prem_30d_rub,
                       COALESCE(prem_discount_pct, 0) AS prem_discount_pct,
                       COALESCE(gram_rub_rate, %s) AS gram_rub_rate,
                       COALESCE(coins_per_rub, %s) AS coins_per_rub,
                       COALESCE(ton_wallet_addr, %s) AS ton_wallet_addr,
                       COALESCE(payment_sandbox_flag, FALSE) AS payment_sandbox_flag
                FROM banka_system_config
                WHERE cfg_uid = 1;
                """,
                (DEFAULT_10D_RUB, DEFAULT_30D_RUB, DEFAULT_GRAM_RUB_RATE, DEFAULT_COINS_PER_RUB, DEFAULT_ADMIN_WALLET),
            )
            cfg = cur.fetchone() or {}
    rate = float(cfg.get("gram_rub_rate") or DEFAULT_GRAM_RUB_RATE)
    if rate <= 1e-8:
        rate = DEFAULT_GRAM_RUB_RATE
    cpr = float(cfg.get("coins_per_rub") or DEFAULT_COINS_PER_RUB)
    if cpr <= 1e-8:
        cpr = DEFAULT_COINS_PER_RUB
    disc = max(0, min(99, int(cfg.get("prem_discount_pct") or 0)))
    r10 = calc_discount_val(float(cfg.get("prem_10d_rub") or DEFAULT_10D_RUB), disc, MIN_TEST_RUB)
    r30 = calc_discount_val(float(cfg.get("prem_30d_rub") or DEFAULT_30D_RUB), disc, MIN_TEST_RUB)
    g10 = max(1e-9, r10 / rate)
    g30 = max(1e-9, r30 / rate)
    is_sbx = bool(cfg.get("payment_sandbox_flag"))
    wallet = SANDBOX_WALLET_ADDR if is_sbx else (str(cfg.get("ton_wallet_addr") or DEFAULT_ADMIN_WALLET).strip() or DEFAULT_ADMIN_WALLET)
    return {
        "gram_rub_rate": rate,
        "coins_per_rub": cpr,
        "discount_pct": disc,
        "rub_10d": r10,
        "rub_30d": r30,
        "gram_10d": g10,
        "gram_30d": g30,
        "wallet": wallet,
        "is_sandbox": is_sbx,
    }


def describe_gram_order(row: dict[str, Any]) -> str:
    kind = str(row.get("order_kind") or "PREMIUM").upper()
    if kind == "COINS":
        return f"🪙 {int(row.get('coins_amount') or 0)} монет GDZgo"
    if kind == "BACKGROUND":
        bg_title = str(row.get("bg_title") or f"Фон #{int(row.get('target_bg_id') or 0)}")
        return f"🎨 Фон «{bg_title}»"
    days = max(1, int(row.get("plan_days") or 30))
    return f"👑 GDZgo Premium ({days} дн.)"


def create_gram_order_for_tg_buyer(
    gdz_user: dict[str, Any],
    order_kind: str,
    plan_days: int = 0,
    coins_amount: int = 0,
    target_bg_id: int = 0,
) -> tuple[dict[str, Any] | None, str | None]:
    buyer_uid = int(gdz_user["rec_uid"])
    clean_kind = order_kind.upper()
    with db_connect() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM banka_system_config WHERE cfg_uid = 1;")
                cfg = cur.fetchone() or {}
                if bool(cfg.get("pay_gram_disabled_tg")):
                    return None, "Оплата через GRAM в Telegram отключена администратором"
                is_sandbox = bool(cfg.get("payment_sandbox_flag"))
                rate = float(cfg.get("gram_rub_rate") or DEFAULT_GRAM_RUB_RATE)
                if rate <= 1e-8:
                    rate = DEFAULT_GRAM_RUB_RATE
                cpr = float(cfg.get("coins_per_rub") or DEFAULT_COINS_PER_RUB)
                if cpr <= 1e-8:
                    cpr = DEFAULT_COINS_PER_RUB
                disc = max(0, min(99, int(cfg.get("prem_discount_pct") or 0)))

                safe_days = 10 if plan_days == 10 else 30
                safe_coins = 0
                safe_bg = 0
                bg_title = ""

                if clean_kind == "BACKGROUND" and target_bg_id > 0:
                    safe_bg = int(target_bg_id)
                    safe_days = 0
                    cur.execute(
                        "SELECT title_txt, COALESCE(price_rub, 0) AS price_rub, COALESCE(discount_pct, 0) AS discount_pct FROM banka_shop_backgrounds WHERE bg_uid = %s;",
                        (safe_bg,),
                    )
                    bg = cur.fetchone()
                    if not bg or float(bg.get("price_rub") or 0) <= 0:
                        return None, "Этот фон не продаётся за GRAM (₽)"
                    bg_title = str(bg.get("title_txt") or f"Фон #{safe_bg}")
                    disc = max(0, min(99, int(bg.get("discount_pct") or 0)))
                    exp_rub = calc_discount_val(float(bg["price_rub"]), disc, MIN_TEST_RUB)
                    eff_gram = max(1e-9, exp_rub / rate)
                elif clean_kind == "COINS":
                    safe_coins = max(1, int(coins_amount or 50))
                    safe_days = 0
                    disc = 0
                    exp_rub = max(MIN_TEST_RUB, safe_coins / cpr)
                    eff_gram = max(1e-9, exp_rub / rate)
                else:
                    clean_kind = "PREMIUM"
                    raw_rub = float(cfg.get("prem_10d_rub") or DEFAULT_10D_RUB) if safe_days == 10 else float(cfg.get("prem_30d_rub") or DEFAULT_30D_RUB)
                    exp_rub = calc_discount_val(raw_rub, disc, MIN_TEST_RUB)
                    eff_gram = max(1e-9, exp_rub / rate)

                wallet = SANDBOX_WALLET_ADDR if is_sandbox else (str(cfg.get("ton_wallet_addr") or DEFAULT_ADMIN_WALLET).strip() or DEFAULT_ADMIN_WALLET)
                if not wallet:
                    return None, "Кошелёк GRAM не настроен администратором"

                base_nano = nano_from_gram(eff_gram)
                ms_now = now_ms()
                expires_ms = ms_now + 30 * 86_400_000

                if safe_bg > 0:
                    cur.execute(
                        "SELECT * FROM banka_crypto_orders WHERE buyer_uid=%s AND COALESCE(target_bg_id,0)=%s AND COALESCE(order_kind,'PREMIUM')='BACKGROUND' AND COALESCE(is_sandbox,FALSE)=%s AND status_tag='PENDING' ORDER BY order_uid DESC LIMIT 1;",
                        (buyer_uid, safe_bg, is_sandbox),
                    )
                else:
                    cur.execute(
                        "SELECT * FROM banka_crypto_orders WHERE buyer_uid=%s AND COALESCE(payment_request_id,0)=0 AND COALESCE(order_kind,'PREMIUM')=%s AND plan_days=%s AND COALESCE(is_sandbox,FALSE)=%s AND status_tag='PENDING' ORDER BY order_uid DESC LIMIT 1;",
                        (buyer_uid, clean_kind, safe_days, is_sandbox),
                    )
                existing = cur.fetchone()
                if existing:
                    old_nano = int(existing.get("amount_gram_nano") or 1)
                    ratio = base_nano / old_nano if old_nano > 0 else 1.0
                    changed = (
                        not is_same_ton_addr(str(existing.get("wallet_addr") or ""), wallet)
                        or int(existing.get("discount_pct") or 0) != disc
                        or int(existing.get("coins_amount") or 0) != safe_coins
                        or abs(float(existing.get("expected_rub") or 0) - exp_rub) > 0.0001
                        or ratio < 0.70 or ratio > 1.40
                    )
                    if not changed:
                        if bg_title:
                            existing["bg_title"] = bg_title
                        return existing, None
                    cur.execute(
                        """
                        UPDATE banka_crypto_orders
                        SET wallet_addr=%s, amount_gram_nano=%s, expected_rub=%s, discount_pct=%s, coins_amount=%s, expires_ms=%s
                        WHERE order_uid=%s AND status_tag='PENDING'
                        RETURNING *;
                        """,
                        (wallet, base_nano, exp_rub, disc, safe_coins, expires_ms, existing["order_uid"]),
                    )
                    upd = cur.fetchone() or existing
                    if bg_title:
                        upd["bg_title"] = bg_title
                    return upd, None

                pfx = "SBX" if is_sandbox else "GDZ"
                unique_memo = ""
                for _ in range(25):
                    cand = f"{pfx}{buyer_uid}-{secrets.randbelow(900000) + 100000}"
                    cur.execute("SELECT 1 FROM banka_crypto_orders WHERE memo_tag=%s LIMIT 1;", (cand,))
                    if not cur.fetchone():
                        unique_memo = cand
                        break
                if not unique_memo:
                    unique_memo = f"{pfx}{buyer_uid}-{ms_now % 10_000_000}"

                cur.execute(
                    "SELECT amount_gram_nano FROM banka_crypto_orders WHERE status_tag='PENDING' AND COALESCE(is_sandbox,FALSE)=%s;",
                    (is_sandbox,),
                )
                busy = {int(r["amount_gram_nano"]) for r in cur.fetchall() if r.get("amount_gram_nano") is not None}
                unique_nano = base_nano
                offset = 1
                while unique_nano in busy and offset < 1000:
                    unique_nano = base_nano + offset
                    offset += 1

                cur.execute(
                    """
                    INSERT INTO banka_crypto_orders
                        (buyer_uid, beneficiary_uid, payment_request_id, plan_days, order_kind, coins_amount, target_bg_id,
                         wallet_addr, amount_gram_nano, expected_rub, discount_pct, memo_tag, status_tag, is_sandbox, created_ms, expires_ms)
                    VALUES (%s, %s, 0, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'PENDING', %s, %s, %s)
                    RETURNING *;
                    """,
                    (
                        buyer_uid, buyer_uid, safe_days, clean_kind, safe_coins, safe_bg,
                        wallet, unique_nano, exp_rub, disc, unique_memo, is_sandbox, ms_now, expires_ms,
                    ),
                )
                row = cur.fetchone()
                if row and bg_title:
                    row["bg_title"] = bg_title
                return row, None


def _parse_nano_any(val: Any) -> int:
    try:
        if isinstance(val, bool) or val is None:
            return 0
        if isinstance(val, (int, float)):
            return int(val)
        return int(str(val).strip())
    except Exception:
        return 0


def _parse_tonapi_events_json(raw_json: str, target_wallet: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        root = json.loads(raw_json)
        for ev in (root.get("events") or []):
            if not isinstance(ev, dict) or ev.get("in_progress"):
                continue
            eid = str(ev.get("event_id") or "").strip()
            ts = int(ev.get("timestamp") or 0)
            for act in (ev.get("actions") or []):
                if not isinstance(act, dict):
                    continue
                if str(act.get("type") or "").lower() != "tontransfer":
                    continue
                tt = act.get("TonTransfer") or {}
                rcpt = str((tt.get("recipient") or {}).get("address") or "").strip()
                snd = str((tt.get("sender") or {}).get("address") or "").strip()
                amt = _parse_nano_any(tt.get("amount"))
                cmt = str(tt.get("comment") or "").strip()
                st = str(act.get("status") or "ok").lower()
                if is_same_ton_addr(rcpt, target_wallet) and amt > 0:
                    out.append({
                        "txHash": eid,
                        "senderAddress": snd,
                        "recipientAddress": rcpt,
                        "amountNano": amt,
                        "timestampSec": ts,
                        "comment": cmt,
                        "isConfirmedOk": st == "ok",
                    })
    except Exception:
        pass
    return out


def _parse_toncenter_txs_json(raw_json: str, target_wallet: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        root = json.loads(raw_json)
        for tr in (root.get("transactions") or []):
            if not isinstance(tr, dict):
                continue
            h = str(tr.get("hash") or "").strip()
            aborted = bool((tr.get("description") or {}).get("aborted"))
            ts = int(tr.get("now") or 0)
            in_msg = tr.get("in_msg") or {}
            dest = str(in_msg.get("destination") or "").strip()
            src = str(in_msg.get("source") or "").strip()
            amt = _parse_nano_any(in_msg.get("value"))
            dec = (in_msg.get("message_content") or {}).get("decoded") or {}
            cmt = str(dec.get("comment") or dec.get("text") or "").strip()
            if h and is_same_ton_addr(dest, target_wallet) and amt > 0:
                out.append({
                    "txHash": h,
                    "senderAddress": src,
                    "recipientAddress": dest,
                    "amountNano": amt,
                    "timestampSec": ts,
                    "comment": cmt,
                    "isConfirmedOk": not aborted,
                })
    except Exception:
        pass
    return out


def _fetch_ton_incoming_txs_sync(wallet_addr: str) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    enc_w = urllib.parse.quote(wallet_addr, safe="")
    for url, parser in (
        (f"https://tonapi.io/v2/accounts/{enc_w}/events?limit=50", _parse_tonapi_events_json),
        (f"https://toncenter.com/api/v3/transactions?account={enc_w}&limit=50", _parse_toncenter_txs_json),
    ):
        try:
            req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "GDZgoBot/1.0"})
            with urllib.request.urlopen(req, timeout=14) as resp:
                if resp.status == 200:
                    collected.extend(parser(resp.read().decode("utf-8", errors="ignore"), wallet_addr))
                    if collected:
                        break
        except Exception:
            pass
    seen: set[str] = set()
    uniq: list[dict[str, Any]] = []
    for t in sorted(collected, key=lambda x: int(x.get("timestampSec") or 0), reverse=True):
        key = f"{t['txHash']}|{t['comment']}|{t['amountNano']}"
        if key not in seen:
            seen.add(key)
            uniq.append(t)
    return uniq


def _match_crypto_order_tx(order: dict[str, Any], txs: list[dict[str, Any]]) -> dict[str, Any] | None:
    amt_nano = int(order.get("amount_gram_nano") or 0)
    if amt_nano <= 0:
        return None
    created_ms = int(order.get("created_ms") or 0)
    order_created_sec = (created_ms // 1000) - 120 if created_ms > 0 else 0
    computed_995 = (amt_nano * 995) // 1000
    min_accepted = amt_nano if amt_nano < 200 else max(1, computed_995)
    wallet = str(order.get("wallet_addr") or "")

    candidates = [
        tx for tx in txs
        if tx.get("isConfirmedOk")
        and tx.get("txHash")
        and is_same_ton_addr(str(tx.get("recipientAddress") or ""), wallet)
        and (order_created_sec <= 0 or int(tx.get("timestampSec") or 0) == 0 or int(tx.get("timestampSec") or 0) >= order_created_sec)
    ]

    expected_memo = str(order.get("memo_tag") or "").strip()
    if expected_memo:
        for tx in candidates:
            if str(tx.get("comment") or "").strip().lower() == expected_memo.lower() and int(tx["amountNano"]) >= min_accepted:
                return tx

    for tx in candidates:
        if not str(tx.get("comment") or "").strip() and int(tx["amountNano"]) == amt_nano:
            return tx

    return None


def fulfill_crypto_order_sync(order_id: int, tx_hash: str, sender_addr: str) -> tuple[dict[str, Any] | None, str | None]:
    clean_hash = (tx_hash or "").strip()
    if order_id <= 0 or not clean_hash:
        return None, "Отсутствует хэш транзакции"
    with db_connect() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT order_uid FROM banka_crypto_orders WHERE tx_hash=%s AND order_uid<>%s LIMIT 1;",
                    (clean_hash, order_id),
                )
                if cur.fetchone():
                    return None, "Эта транзакция уже была использована для другого заказа"

                cur.execute(
                    """
                    UPDATE banka_crypto_orders
                    SET status_tag='PAID', tx_hash=%s, sender_addr=%s, confirmed_stamp=CURRENT_TIMESTAMP
                    WHERE order_uid=%s AND status_tag<>'PAID'
                    RETURNING *;
                    """,
                    (clean_hash, (sender_addr or "").strip(), order_id),
                )
                ord_row = cur.fetchone()
                if not ord_row:
                    return None, "Заказ уже подтверждён или не найден"

                buyer_uid = int(ord_row["buyer_uid"])
                beneficiary = int(ord_row.get("beneficiary_uid") or 0)
                target_uid = beneficiary if beneficiary > 0 else buyer_uid
                kind = str(ord_row.get("order_kind") or "PREMIUM").upper()
                days = max(1, int(ord_row.get("plan_days") or 30))
                coins_amt = max(1, int(ord_row.get("coins_amount") or 1))
                bg_id = int(ord_row.get("target_bg_id") or 0)
                exp_rub = float(ord_row.get("expected_rub") or 0.0)
                gram_str = gram_str_from_nano(int(ord_row.get("amount_gram_nano") or 0))
                is_sbx = bool(ord_row.get("is_sandbox"))
                sbx_tag = " (Песочница)" if is_sbx else ""
                issuer_lbl = "TON Sandbox" if is_sbx else "TON / GRAM"
                ms_now = now_ms()

                if kind == "BACKGROUND" and bg_id > 0:
                    cur.execute("SELECT title_txt FROM banka_shop_backgrounds WHERE bg_uid=%s;", (bg_id,))
                    bg = cur.fetchone()
                    bg_title = str((bg or {}).get("title_txt") or f"Фон #{bg_id}")
                    ord_row["bg_title"] = bg_title
                    cur.execute(
                        "INSERT INTO banka_user_backgrounds (owner_uid, bg_uid, granted_via) VALUES (%s,%s,'GRAM') ON CONFLICT DO NOTHING;",
                        (target_uid, bg_id),
                    )
                    cur.execute("UPDATE banka_profiles_vault SET active_bg_id=%s WHERE rec_uid=%s;", (bg_id, target_uid))
                    cur.execute(
                        "UPDATE banka_shop_backgrounds SET sold_count=COALESCE(sold_count,0)+1, earned_rub=COALESCE(earned_rub,0)+%s WHERE bg_uid=%s;",
                        (exp_rub, bg_id),
                    )
                    insert_user_notice(
                        cur,
                        target_uid,
                        "COIN_PURCHASE_REWARD",
                        f"Фон «{bg_title}» приобретён!{sbx_tag}",
                        f"Поступление {gram_str} GRAM проверено{sbx_tag}. Новый фон профиля добавлен в вашу коллекцию.",
                        issuer_lbl,
                    )
                elif kind == "COINS":
                    cur.execute("UPDATE banka_profiles_vault SET vault_tokens=COALESCE(vault_tokens,0)+%s WHERE rec_uid=%s;", (coins_amt, target_uid))
                    insert_user_notice(
                        cur,
                        target_uid,
                        "COIN_PURCHASE_REWARD",
                        f"Монеты зачислены!{sbx_tag}",
                        f"Поступление {gram_str} GRAM проверено{sbx_tag}. Вам начислено +{coins_amt} монет.",
                        issuer_lbl,
                    )
                else:
                    cur.execute("SELECT rec_uid, premium_until_ms, vip_flag, referred_by_uid, entry_tag, title_first, title_last FROM banka_profiles_vault WHERE rec_uid=%s FOR UPDATE;", (target_uid,))
                    tu = cur.fetchone()
                    if tu:
                        curr_vip = bool(tu.get("vip_flag"))
                        cur_u = tu.get("premium_until_ms")
                        is_perm = curr_vip and cur_u is None
                        if is_perm:
                            next_ms = None
                        else:
                            base_ms = int(cur_u) if (cur_u is not None and int(cur_u) > ms_now) else ms_now
                            next_ms = base_ms + days * 86_400_000
                        cur.execute("UPDATE banka_profiles_vault SET vip_flag=TRUE, premium_until_ms=%s WHERE rec_uid=%s;", (next_ms, target_uid))
                        insert_user_notice(
                            cur,
                            target_uid,
                            "PREMIUM_GRANTED",
                            f"Оплата GRAM подтверждена!{sbx_tag}",
                            f"Поступление {gram_str} GRAM проверено{sbx_tag}. Вам активирован Premium на {days} дней.",
                            issuer_lbl,
                        )
                        inv_uid = tu.get("referred_by_uid")
                        if inv_uid and int(inv_uid) != target_uid:
                            inv_id = int(inv_uid)
                            cur.execute(
                                "UPDATE banka_profiles_vault SET vault_tokens=COALESCE(vault_tokens,0)+30, referral_earned_coins=COALESCE(referral_earned_coins,0)+30 WHERE rec_uid=%s;",
                                (inv_id,),
                            )
                            cur.execute(
                                "INSERT INTO banka_referral_ledger (inviter_uid, referral_uid, reward_type, coins_delta, note_txt) VALUES (%s,%s,'PREMIUM_BONUS',30,%s);",
                                (inv_id, target_uid, f"Бонус за Premium {days} дн. (GRAM){sbx_tag}"),
                            )
                cur.execute("SELECT entry_tag, COALESCE(tg_user_id, 0) AS tg_user_id FROM banka_profiles_vault WHERE rec_uid=%s;", (target_uid,))
                u_info = cur.fetchone() or {}
                ord_row["buyer_login"] = str(u_info.get("entry_tag") or "")
                ord_row["buyer_tg_uid"] = int(u_info.get("tg_user_id") or 0)
                return ord_row, None


def verify_and_fulfill_gram_order(order_uid: int, expected_buyer_uid: int | None = None) -> tuple[bool, dict[str, Any] | None, str]:
    with db_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT o.*, COALESCE(b.title_txt, '') AS bg_title, COALESCE(p.entry_tag, '') AS buyer_login
                FROM banka_crypto_orders o
                LEFT JOIN banka_shop_backgrounds b ON b.bg_uid = o.target_bg_id
                LEFT JOIN banka_profiles_vault p ON p.rec_uid = o.buyer_uid
                WHERE o.order_uid = %s;
                """,
                (order_uid,),
            )
            ord_row = cur.fetchone()
    if not ord_row:
        return False, None, "Заказ не найден"
    if expected_buyer_uid is not None and int(ord_row["buyer_uid"]) != int(expected_buyer_uid):
        return False, None, "Заказ принадлежит другому аккаунту"
    if str(ord_row.get("status_tag") or "").upper() == "PAID":
        return True, ord_row, "Заказ уже оплачен!"

    if bool(ord_row.get("is_sandbox")):
        with db_connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT event_json FROM banka_ton_sandbox_txs WHERE status_tag='ok' ORDER BY tx_uid DESC LIMIT 50;")
                txs: list[dict[str, Any]] = []
                for sr in cur.fetchall():
                    txs.extend(_parse_tonapi_events_json(sr["event_json"], str(ord_row["wallet_addr"])))
    else:
        txs = _fetch_ton_incoming_txs_sync(str(ord_row["wallet_addr"]))

    matched = _match_crypto_order_tx(ord_row, txs)
    if not matched:
        return False, ord_row, "Платёж пока не найден в сети TON. Подождите 10–20 секунд после отправки и нажмите «Проверить оплату»."

    paid_row, err = fulfill_crypto_order_sync(order_uid, str(matched["txHash"]), str(matched.get("senderAddress") or ""))
    if err:
        return False, ord_row, err
    return True, paid_row, "Оплата GRAM подтверждена!"


def sandbox_pay_gram_order(order_uid: int, expected_buyer_uid: int | None = None) -> tuple[bool, dict[str, Any] | None, str]:
    with db_connect() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT payment_sandbox_flag FROM banka_system_config WHERE cfg_uid = 1;")
                cfg = cur.fetchone() or {}
                if not bool(cfg.get("payment_sandbox_flag")):
                    return False, None, "Режим песочницы (Sandbox) выключен в настройках"
                cur.execute("SELECT * FROM banka_crypto_orders WHERE order_uid=%s FOR UPDATE;", (order_uid,))
                ord_row = cur.fetchone()
                if not ord_row:
                    return False, None, "Заказ не найден"
                if expected_buyer_uid is not None and int(ord_row["buyer_uid"]) != int(expected_buyer_uid):
                    return False, None, "Нет доступа к заказу"
                if str(ord_row.get("status_tag") or "").upper() == "PAID":
                    return True, ord_row, "Заказ уже оплачен!"
                if not bool(ord_row.get("is_sandbox")):
                    return False, ord_row, "Этот заказ создан не в Sandbox-режиме"

                ev_id = "sbx_" + secrets.token_hex(16)
                ts_sec = int(time.time())
                rcpt_raw = normalize_ton_addr_raw(str(ord_row["wallet_addr"])) or str(ord_row["wallet_addr"])
                snd_raw = SANDBOX_SENDER_ADDR
                nano = int(ord_row["amount_gram_nano"])
                memo = str(ord_row.get("memo_tag") or "").strip()
                ev_json = json.dumps({
                    "events": [{
                        "event_id": ev_id,
                        "timestamp": ts_sec,
                        "in_progress": False,
                        "actions": [{
                            "type": "TonTransfer",
                            "status": "ok",
                            "TonTransfer": {
                                "sender": {"address": snd_raw},
                                "recipient": {"address": rcpt_raw},
                                "amount": str(nano),
                                "comment": memo,
                            },
                        }],
                    }]
                }, ensure_ascii=False)
                cur.execute(
                    """
                    INSERT INTO banka_ton_sandbox_txs (event_id, recipient_addr, sender_addr, amount_nano, comment_txt, status_tag, event_json, created_sec)
                    VALUES (%s,%s,%s,%s,%s,'ok',%s,%s);
                    """,
                    (ev_id, rcpt_raw, snd_raw, nano, memo, ev_json, ts_sec),
                )
    paid_row, err = fulfill_crypto_order_sync(order_uid, ev_id, SANDBOX_SENDER_ADDR)
    if err:
        return False, ord_row, err
    return True, paid_row, "Тестовая оплата GRAM выполнена!"


def send_gram_shop_categories(chat_id: int, gdz_user: dict[str, Any]) -> None:
    flags = get_feature_flags()
    gram_off = flags["pay_gram_disabled_tg"]
    gp = get_runtime_gram_pricing()
    disc_note = f" (скидка -{gp['discount_pct']}%)" if gp["discount_pct"] > 0 else ""
    sbx_note = "\n🧪 <b>Включён режим Sandbox (тестовая оплата)</b>" if gp["is_sandbox"] else ""
    off_note = "\n\n⛔ <b>Оплата через GRAM сейчас временно недоступна.</b>" if gram_off else ""
    text = (
        f"💎 <b>Оплата в GRAM (TON)</b>{sbx_note}\n"
        f"Аккаунт: <code>@{html.escape(str(gdz_user['entry_tag']))}</code>\n"
        f"Курс: <b>1 GRAM ≈ {gp['gram_rub_rate']:g} ₽</b>{disc_note}{off_note}\n\n"
        f"Доступна мгновенная оплата через <b>Gram Wallet</b> (открывается сразу с суммой или переходит на скачивание) и внутренний кошелёк <b>Telegram @wallet</b>:"
    )
    suffix = " — ⛔ Временно недоступно" if gram_off else ""
    kb = types.InlineKeyboardMarkup(row_width=1)
    kb.add(
        types.InlineKeyboardButton(
            text=f"👑 Premium 10 дн. — {gram_str_from_nano(nano_from_gram(gp['gram_10d']))} GRAM{suffix}",
            callback_data="buy:gram:prem10",
        ),
        types.InlineKeyboardButton(
            text=f"👑 Premium 30 дн. — {gram_str_from_nano(nano_from_gram(gp['gram_30d']))} GRAM{suffix}",
            callback_data="buy:gram:prem30",
        ),
        types.InlineKeyboardButton(
            text=f"🪙 Купить монеты за GRAM{suffix}",
            callback_data="shop:gram_coins",
        ),
        types.InlineKeyboardButton(
            text=f"🎨 Фоны профиля за GRAM{suffix}",
            callback_data="shop:gram_bgs",
        ),
        types.InlineKeyboardButton(
            text="⬅️ Назад в магазин",
            callback_data="shop:menu",
        ),
    )
    bot.send_message(chat_id, text, parse_mode="HTML", reply_markup=kb)


def send_gram_invoice_for_order(chat_id: int, order: dict[str, Any]) -> None:
    oid = int(order["order_uid"])
    nano = int(order["amount_gram_nano"])
    gram_txt = gram_str_from_nano(nano)
    wallet = str(order["wallet_addr"]).strip()
    memo = str(order["memo_tag"]).strip()
    exp_rub = float(order.get("expected_rub") or 0.0)
    is_sbx = bool(order.get("is_sandbox"))
    item_title = describe_gram_order(order)

    q_w = urllib.parse.quote(wallet, safe="")
    q_m = urllib.parse.quote(memo, safe="")
    tk_url = f"https://app.tonkeeper.com/transfer/{q_w}?amount={nano}&text={q_m}"
    if PUBLIC_URL.startswith("https://"):
        gw_url = f"{PUBLIC_URL}/gram-open?w={q_w}&a={nano}&m={q_m}"
        sig = sign_gram_order(oid)
        walt_webapp = types.WebAppInfo(url=f"{PUBLIC_URL}/tg-wallet-pay?order_id={oid}&sig={sig}")
    elif PUBLIC_URL.startswith("http://"):
        gw_url = f"{PUBLIC_URL}/gram-open?w={q_w}&a={nano}&m={q_m}"
        walt_webapp = None
    else:
        gw_url = GRAM_WALLET_DOWNLOAD_HUB
        walt_webapp = None

    kb = types.InlineKeyboardMarkup(row_width=1)
    kb.add(types.InlineKeyboardButton(text="📲 Оплатить в Gram Wallet", url=gw_url))
    if walt_webapp is not None:
        kb.add(types.InlineKeyboardButton(text="👛 Оплатить через @wallet (Telegram)", web_app=walt_webapp))
    else:
        kb.add(types.InlineKeyboardButton(text="👛 Оплатить через @wallet (Telegram)", url="https://t.me/wallet"))
    kb.add(types.InlineKeyboardButton(text="💎 Открыть Tonkeeper", url=tk_url))
    kb.add(types.InlineKeyboardButton(text="🔍 Проверить оплату", callback_data=f"gram_check:{oid}"))
    if is_sbx:
        kb.add(types.InlineKeyboardButton(text="🧪 Оплатить мгновенно (Sandbox)", callback_data=f"gram_sbx:{oid}"))
    kb.add(types.InlineKeyboardButton(text="❌ Отменить заказ", callback_data=f"gram_cancel:{oid}"))

    sbx_badge = " 🧪 [SANDBOX]" if is_sbx else ""
    msg_text = (
        f"💎 <b>Счёт на оплату в GRAM (TON){sbx_badge}</b>\n\n"
        f"Товар: <b>{html.escape(item_title)}</b>\n"
        f"Точная сумма: <code>{gram_txt}</code> GRAM (~{exp_rub:.2f} ₽)\n"
        f"Кошелёк: <code>{html.escape(wallet)}</code>\n"
        f"Комментарий (Memo): <code>{html.escape(memo)}</code>\n\n"
        f"• Нажмите <b>«Оплатить в Gram Wallet»</b> — откроется приложение с заполненным переводом (если его нет, сразу откроется ссылка для скачивания).\n"
        f"• Либо нажмите <b>«Оплатить через @wallet (Telegram)»</b> — внутренний кошелёк Telegram откроется с готовыми данными, останется нажать кнопку оплаты!"
    )
    bot.send_message(chat_id, msg_text, parse_mode="HTML", reply_markup=kb)


def generate_pay_code() -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(6))


def describe_order(row: dict[str, Any]) -> tuple[str, str]:
    kind = str(row.get("item_kind") or "").upper()
    if kind == "COINS":
        coins = int(row.get("coins_amount") or 0)
        return (
            f"{coins} монет GDZgo",
            f"Пополнение баланса на {coins} монет для аккаунта @{row.get('buyer_login') or 'user'}",
        )
    if kind == "BACKGROUND":
        bg_title = str(row.get("bg_title") or f"Фон #{row.get('target_bg_id') or 0}")
        return (
            f"Фон «{bg_title}»",
            f"Эксклюзивный фон профиля для аккаунта @{row.get('buyer_login') or 'user'}",
        )
    days = int(row.get("plan_days") or 30)
    return (
        f"GDZgo Premium ({days} дн.)",
        f"Премиум-доступ на {days} дней для аккаунта @{row.get('buyer_login') or 'user'}",
    )


def insert_user_notice(
    cur: psycopg.Cursor,
    target_uid: int,
    kind_tag: str,
    title_txt: str,
    body_txt: str,
    issuer_label: str = "Telegram Stars",
) -> None:
    cur.execute(
        """
        INSERT INTO banka_user_notices (
            target_uid, kind_tag, title_txt, body_txt, reason_txt, issuer_label, seen_flag
        )
        VALUES (%s, %s, %s, %s, '', %s, FALSE);
        """,
        (target_uid, kind_tag, title_txt[:160], body_txt, issuer_label[:150]),
    )


def grant_timed_premium_in_tx(
    cur: psycopg.Cursor,
    user_id: int,
    days: int,
    stars_amount: int,
) -> None:
    cur.execute(
        "SELECT vip_flag, premium_until_ms FROM banka_profiles_vault WHERE rec_uid = %s FOR UPDATE;",
        (user_id,),
    )
    u = cur.fetchone()
    if not u:
        raise RuntimeError("Пользователь не найден")

    curr_vip = bool(u.get("vip_flag"))
    curr_until = u.get("premium_until_ms")
    cur_ms = now_ms()
    is_permanent_admin_vip = curr_vip and curr_until is None
    if is_permanent_admin_vip:
        new_until = None
    else:
        base = curr_until if (curr_vip and curr_until is not None and int(curr_until) > cur_ms) else cur_ms
        new_until = int(base) + int(days) * 86_400_000

    cur.execute(
        "UPDATE banka_profiles_vault SET vip_flag = TRUE, premium_until_ms = %s WHERE rec_uid = %s;",
        (new_until, user_id),
    )
    insert_user_notice(
        cur,
        user_id,
        "PREMIUM_GRANTED",
        f"Оплата ⭐ {stars_amount} подтверждена!",
        f"Через Telegram Stars оплачен и активирован Premium на {days} дней.",
        "Telegram Stars",
    )

    # Реферальный бонус пригласившему (+30 монет) — как в Android-приложении
    cur.execute(
        """
        SELECT referred_by_uid, entry_tag, title_first, title_last
        FROM banka_profiles_vault
        WHERE rec_uid = %s;
        """,
        (user_id,),
    )
    ref_row = cur.fetchone()
    inviter_id = int(ref_row.get("referred_by_uid") or 0) if ref_row else 0
    if inviter_id > 0 and inviter_id != user_id:
        bonus = 30
        buyer_label = (
            f"{ref_row.get('title_first') or ''} {ref_row.get('title_last') or ''}".strip()
            or (ref_row.get("entry_tag") or "Пользователь")
        )
        cur.execute(
            "UPDATE banka_profiles_vault SET vault_tokens = vault_tokens + %s WHERE rec_uid = %s;",
            (bonus, inviter_id),
        )
        cur.execute(
            "UPDATE banka_profiles_vault SET referral_earned_coins = COALESCE(referral_earned_coins, 0) + %s WHERE rec_uid = %s;",
            (bonus, user_id),
        )
        cur.execute(
            """
            INSERT INTO banka_referral_ledger (inviter_uid, referral_uid, reward_type, coins_delta, note_txt)
            VALUES (%s, %s, 'PREMIUM_BUY', %s, %s);
            """,
            (inviter_id, user_id, bonus, f"Покупка Premium: {days} дней за Telegram Stars"),
        )
        insert_user_notice(
            cur,
            inviter_id,
            "REFERRAL_REWARD",
            f"+{bonus} монет за покупку Premium рефералом",
            f"Ваш реферал {buyer_label} оформил Premium ({days} дней, Telegram Stars). Вам начислено +{bonus} монет!",
            "Реферальная программа",
        )


def delete_uncleaned_invoices_for_order(order_uid: int) -> None:
    try:
        with db_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT chat_id, message_id
                    FROM banka_stars_invoices
                    WHERE order_uid = %s AND COALESCE(cleaned_flag, FALSE) = FALSE;
                    """,
                    (order_uid,),
                )
                rows = cur.fetchall()
                for inv in rows:
                    try:
                        bot.delete_message(int(inv["chat_id"]), int(inv["message_id"]))
                    except Exception:
                        pass
                if rows:
                    cur.execute(
                        "UPDATE banka_stars_invoices SET cleaned_flag = TRUE WHERE order_uid = %s;",
                        (order_uid,),
                    )
    except Exception:
        pass


def send_stars_invoice_for_order(chat_id: int, order: dict[str, Any]) -> None:
    order_uid = int(order["order_uid"])
    stars_amt = int(order["stars_amount"])
    pay_code = str(order["pay_code"]).upper()
    title, desc = describe_order(order)

    # Закрываем старые счета по этому заказу, если они были
    delete_uncleaned_invoices_for_order(order_uid)

    kb = types.InlineKeyboardMarkup()
    kb.add(
        types.InlineKeyboardButton(
            text=f"⭐ Оплатить {stars_amt} Stars",
            pay=True,
        )
    )
    kb.add(
        types.InlineKeyboardButton(
            text="❌ Отменить оплату",
            callback_data=f"cancel_order:{order_uid}",
        )
    )

    msg = bot.send_invoice(
        chat_id=chat_id,
        title=title[:32],
        description=f"{desc}\nКод заказа: {pay_code}"[:255],
        invoice_payload=f"gdz_order:{order_uid}:{pay_code}",
        provider_token="",  # Обязательно пустая строка для Telegram Stars (XTR)
        currency="XTR",
        prices=[types.LabeledPrice(label=title[:32], amount=stars_amt)],
        reply_markup=kb,
    )

    try:
        with db_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO banka_stars_invoices (order_uid, chat_id, message_id, cleaned_flag, created_ms)
                    VALUES (%s, %s, %s, FALSE, %s);
                    """,
                    (order_uid, chat_id, msg.message_id, now_ms()),
                )
    except Exception:
        pass


def create_order_for_tg_buyer(
    gdz_user: dict[str, Any],
    tg_user_id: int,
    item_kind: str,
    plan_days: int = 0,
    coins_amount: int = 0,
    target_bg_id: int = 0,
    stars_amount: int = 1,
) -> dict[str, Any]:
    buyer_uid = int(gdz_user["rec_uid"])
    buyer_login = str(gdz_user.get("entry_tag") or "").strip()[:100]
    ts = now_ms()
    with db_connect() as conn:
        with conn.cursor() as cur:
            if get_feature_flags(cur)["pay_stars_disabled_tg"]:
                raise RuntimeError("Оплата через Telegram Stars в Telegram отключена администратором")
            cur.execute(
                """
                UPDATE banka_stars_orders
                SET status_tag = 'CANCELLED'
                WHERE buyer_uid = %s AND status_tag = 'PENDING'
                RETURNING order_uid;
                """,
                (buyer_uid,),
            )
            cancelled = cur.fetchall()

            inserted = None
            for _ in range(8):
                code = generate_pay_code()
                cur.execute(
                    """
                    INSERT INTO banka_stars_orders (
                        pay_code, buyer_uid, buyer_login, item_kind,
                        plan_days, coins_amount, target_bg_id, stars_amount,
                        status_tag, telegram_user_id, ui_celebrated, created_ms
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'PENDING', %s, FALSE, %s)
                    ON CONFLICT (pay_code) DO NOTHING
                    RETURNING order_uid, pay_code, buyer_uid, buyer_login, item_kind,
                              plan_days, coins_amount, target_bg_id, stars_amount, status_tag;
                    """,
                    (
                        code,
                        buyer_uid,
                        buyer_login,
                        item_kind,
                        max(0, int(plan_days)),
                        max(0, int(coins_amount)),
                        max(0, int(target_bg_id)),
                        max(1, int(stars_amount)),
                        tg_user_id,
                        ts,
                    ),
                )
                row = cur.fetchone()
                if row:
                    inserted = row
                    break
            if not inserted:
                raise RuntimeError("Не удалось создать код заказа")
            if target_bg_id > 0:
                cur.execute(
                    "SELECT title_txt FROM banka_shop_backgrounds WHERE bg_uid = %s;",
                    (target_bg_id,),
                )
                bg = cur.fetchone()
                inserted["bg_title"] = bg["title_txt"] if bg else f"Фон #{target_bg_id}"

    for c in cancelled:
        delete_uncleaned_invoices_for_order(int(c["order_uid"]))
    return inserted


def main_menu_markup(linked_login: str = "") -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=1)
    kb.add(
        types.InlineKeyboardButton(
            text="⭐ Купить в боте (Premium / Монеты / Фоны)",
            callback_data="shop:menu",
        )
    )
    kb.add(
        types.InlineKeyboardButton(
            text="🔐 Ввести код для входа",
            callback_data="tgauth:enter_code",
        )
    )
    kb.add(
        types.InlineKeyboardButton(
            text="🔔 Уведомления (чаты / жалобы)",
            callback_data="notif:menu",
        )
    )
    acc_text = (
        f"🔄 Сменить аккаунт GDZgo (@{linked_login})"
        if linked_login
        else "🔗 Привязать аккаунт GDZgo"
    )
    kb.add(types.InlineKeyboardButton(text=acc_text, callback_data="shop:link"))
    return kb


def find_gdz_user_by_login(login_text: str) -> dict[str, Any] | None:
    clean = login_text.strip().lstrip("@").lower()
    if not clean:
        return None
    with db_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT rec_uid, entry_tag, title_first, title_last,
                       COALESCE(ban_flag, FALSE) AS ban_flag,
                       COALESCE(vip_flag, FALSE) AS vip_flag,
                       COALESCE(vault_tokens, 0) AS vault_tokens
                FROM banka_profiles_vault
                WHERE LOWER(entry_tag) = %s OR LOWER(chat_username) = %s
                LIMIT 1;
                """,
                (clean, clean),
            )
            return cur.fetchone()


def get_linked_gdz_user(tg_user_id: int) -> dict[str, Any] | None:
    with db_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT u.rec_uid, u.entry_tag, u.title_first, u.title_last,
                       COALESCE(u.ban_flag, FALSE) AS ban_flag,
                       COALESCE(u.vip_flag, FALSE) AS vip_flag,
                       COALESCE(u.vault_tokens, 0) AS vault_tokens
                FROM banka_bot_users bu
                JOIN banka_profiles_vault u
                  ON u.rec_uid = COALESCE(NULLIF(bu.linked_gdz_uid, 0), NULLIF(bu.gdz_user_id, 0), 0)
                WHERE bu.tg_user_id = %s
                  AND COALESCE(NULLIF(bu.linked_gdz_uid, 0), NULLIF(bu.gdz_user_id, 0), 0) > 0
                LIMIT 1;
                """,
                (tg_user_id,),
            )
            return cur.fetchone()


def get_bound_gdz_user_in_tx(cur: psycopg.Cursor, tg_user_id: int) -> dict[str, Any] | None:
    if int(tg_user_id or 0) <= 0:
        return None
    cur.execute(
        """
        SELECT rec_uid, entry_tag, title_first, title_last,
               COALESCE(tg_user_id, 0) AS tg_user_id,
               COALESCE(ban_flag, FALSE) AS ban_flag,
               COALESCE(vip_flag, FALSE) AS vip_flag,
               COALESCE(vault_tokens, 0) AS vault_tokens
        FROM banka_profiles_vault
        WHERE tg_user_id = %s
        ORDER BY CASE WHEN LEFT(LOWER(entry_tag), 3) = 'tg_' THEN 1 ELSE 0 END ASC, rec_uid ASC
        LIMIT 1;
        """,
        (int(tg_user_id),),
    )
    return cur.fetchone()


def get_bound_gdz_user(tg_user_id: int) -> dict[str, Any] | None:
    if int(tg_user_id or 0) <= 0:
        return None
    with db_connect() as conn:
        with conn.cursor() as cur:
            return get_bound_gdz_user_in_tx(cur, tg_user_id)


def tgauth_cancel_input_markup() -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=1)
    kb.add(types.InlineKeyboardButton(text="❌ Отмена", callback_data="tgauth:cancel_input"))
    return kb


def prompt_enter_auth_code(chat_id: int, tg_user_id: int) -> None:
    bound_user = get_bound_gdz_user(tg_user_id)
    if not bound_user:
        with state_lock:
            user_states.pop(tg_user_id, None)
        bot.send_message(
            chat_id,
            "🔗 <b>К вашему Telegram ещё не привязан аккаунт GDZgo.</b>\n\n"
            "Сначала закрепите аккаунт через <code>/link ваш_логин ваш_пароль</code> "
            "или в приложении GDZgo (Настройки → «Закрепить Telegram»), "
            "после чего вы сможете входить по 6-значному коду.",
            parse_mode="HTML",
            reply_markup=main_menu_markup(),
        )
        return
    if bound_user.get("ban_flag"):
        with state_lock:
            user_states.pop(tg_user_id, None)
        bot.send_message(
            chat_id,
            "⛔ Закреплённый аккаунт GDZgo заблокирован.",
            reply_markup=main_menu_markup(),
        )
        return
    with state_lock:
        user_states[tg_user_id] = {"step": "WAIT_TG_AUTH_CODE"}
    login_str = html.escape(str(bound_user.get("entry_tag") or ""))
    bot.send_message(
        chat_id,
        f"🔐 <b>Вход в аккаунт по коду</b>\n\n"
        f"Закреплённый аккаунт: <code>@{login_str}</code>\n"
        f"Откройте вход через Telegram в приложении GDZgo на телефоне или другом устройстве и введите <b>6-значный код</b> с экрана:",
        parse_mode="HTML",
        reply_markup=tgauth_cancel_input_markup(),
    )


def confirm_tg_auth_request_in_tx(
    tg_user: types.User,
    *,
    token: str = "",
    code: str = "",
    require_bound_for_auto: bool = False,
) -> tuple[str, dict[str, Any] | None, dict[str, Any] | None]:
    tg_uid = int(tg_user.id)
    tg_uname = (tg_user.username or "").strip().lstrip("@")[:120]
    clean_tok = token.strip()
    clean_code = code.strip()
    if not clean_tok and not clean_code:
        return "not_found", None, None

    with db_connect() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                if clean_tok:
                    cur.execute(
                        "SELECT * FROM banka_tg_auth_requests WHERE token = %s FOR UPDATE;",
                        (clean_tok,),
                    )
                    req_row = cur.fetchone()
                    if not req_row:
                        return "not_found", None, None
                    st_up = str(req_row.get("status_tag") or "").upper()
                    if st_up == "EXPIRED":
                        return "expired", None, req_row
                    if st_up != "PENDING":
                        return "already", None, req_row
                else:
                    cur.execute(
                        """
                        SELECT * FROM banka_tg_auth_requests
                        WHERE status_tag = 'PENDING'
                          AND (code1 = %s OR code2 = %s)
                          AND (
                              mode IN ('AUTO', 'LOGIN_PINNED')
                              OR (mode = 'BIND' AND COALESCE(tg_user_id, 0) IN (0, %s))
                          )
                        ORDER BY CASE WHEN tg_user_id = %s THEN 0 ELSE 1 END, req_uid DESC
                        LIMIT 1
                        FOR UPDATE;
                        """,
                        (clean_code, clean_code, tg_uid, tg_uid),
                    )
                    req_row = cur.fetchone()
                    if not req_row:
                        cur.execute(
                            """
                            SELECT status_tag, created_ms, mode, device_model, source_app
                            FROM banka_tg_auth_requests
                            WHERE (code1 = %s OR code2 = %s)
                            ORDER BY req_uid DESC
                            LIMIT 1;
                            """,
                            (clean_code, clean_code),
                        )
                        prev = cur.fetchone()
                        if prev:
                            prev_st = str(prev.get("status_tag") or "").upper()
                            prev_ms = int(prev.get("created_ms") or 0)
                            if prev_st == "EXPIRED" or (prev_st == "PENDING" and prev_ms > 0 and (now_ms() - prev_ms) > 600_000):
                                return "expired", None, prev
                            if prev_st != "PENDING":
                                return "already", None, prev
                        return "not_found", None, None

                tok = str(req_row["token"])
                req_mode = str(req_row.get("mode") or "AUTO").upper()
                created_ms = int(req_row.get("created_ms") or 0)
                src_up = str(req_row.get("source_app") or "").strip().upper()
                flags_tx = get_feature_flags(cur) if req_mode != "BIND" else {}
                if created_ms > 0 and (now_ms() - created_ms) > 600_000:
                    cur.execute(
                        "UPDATE banka_tg_auth_requests SET status_tag = 'EXPIRED' WHERE token = %s;",
                        (tok,),
                    )
                    return "expired", None, req_row
                if req_mode != "BIND" and (
                    (src_up == "APK" and flags_tx.get("tg_auth_disabled_apk"))
                    or (src_up != "APK" and flags_tx.get("tg_auth_disabled_miniapp"))
                ):
                    return "auth_disabled", None, req_row

                if req_mode == "BIND":
                    target_uid = int(req_row.get("gdz_user_id") or 0)
                    cur.execute(
                        """
                        SELECT rec_uid, entry_tag, title_first, title_last,
                               COALESCE(ban_flag, FALSE) AS ban_flag,
                               COALESCE(vip_flag, FALSE) AS vip_flag,
                               COALESCE(vault_tokens, 0) AS vault_tokens
                        FROM banka_profiles_vault
                        WHERE rec_uid = %s
                        FOR UPDATE;
                        """,
                        (target_uid,),
                    )
                    u_row = cur.fetchone()
                    if not u_row:
                        return "not_found", None, req_row
                    if u_row.get("ban_flag"):
                        return "banned", u_row, req_row
                    u_uid = int(u_row["rec_uid"])
                    u_login = str(u_row["entry_tag"])
                    cur.execute(
                        "UPDATE banka_profiles_vault SET tg_user_id = NULL WHERE tg_user_id = %s AND rec_uid <> %s;",
                        (tg_uid, u_uid),
                    )
                    cur.execute(
                        "UPDATE banka_profiles_vault SET tg_user_id = %s WHERE rec_uid = %s;",
                        (tg_uid, u_uid),
                    )
                    cur.execute(
                        """
                        UPDATE banka_tg_auth_requests
                        SET status_tag = 'CONFIRMED',
                            tg_user_id = %s,
                            tg_username = %s,
                            gdz_user_id = %s,
                            gdz_login = %s,
                            push_sent = TRUE,
                            resolved_at = CURRENT_TIMESTAMP
                        WHERE token = %s;
                        """,
                        (tg_uid, tg_uname, u_uid, u_login, tok),
                    )
                    cur.execute(
                        """
                        UPDATE banka_bot_users
                        SET linked_gdz_uid = %s,
                            linked_gdz_login = %s,
                            gdz_user_id = %s,
                            gdz_login = %s,
                            last_active_at = CURRENT_TIMESTAMP
                        WHERE tg_user_id = %s;
                        """,
                        (u_uid, u_login, u_uid, u_login, tg_uid),
                    )
                    return "ok_bind", u_row, req_row

                if req_mode == "LOGIN_PINNED":
                    expected_tg = int(req_row.get("tg_user_id") or 0)
                    target_uid = int(req_row.get("gdz_user_id") or 0)
                    if expected_tg <= 0 or expected_tg != tg_uid:
                        return "wrong_tg", None, req_row
                    cur.execute(
                        """
                        SELECT rec_uid, entry_tag, title_first, title_last,
                               COALESCE(tg_user_id, 0) AS tg_user_id,
                               COALESCE(ban_flag, FALSE) AS ban_flag,
                               COALESCE(vip_flag, FALSE) AS vip_flag,
                               COALESCE(vault_tokens, 0) AS vault_tokens
                        FROM banka_profiles_vault
                        WHERE rec_uid = %s
                        LIMIT 1;
                        """,
                        (target_uid,),
                    )
                    u_row = cur.fetchone()
                    if not u_row or int(u_row.get("tg_user_id") or 0) != tg_uid:
                        return "wrong_tg", None, req_row
                    if u_row.get("ban_flag"):
                        return "banned", u_row, req_row
                    ev_kind = "ВХОД"
                else:
                    if require_bound_for_auto:
                        u_row = get_bound_gdz_user_in_tx(cur, tg_uid)
                        if not u_row:
                            return "not_bound", None, req_row
                        is_new = False
                    else:
                        u_row, is_new = find_or_create_gdz_user_for_tg(cur, tg_user)
                    if u_row.get("ban_flag"):
                        return "banned", u_row, req_row
                    ev_kind = "РЕГИСТРАЦИЯ" if is_new else "ВХОД"

                u_uid = int(u_row["rec_uid"])
                u_login = str(u_row["entry_tag"])
                cur.execute(
                    """
                    UPDATE banka_tg_auth_requests
                    SET status_tag = 'CONFIRMED',
                        tg_user_id = %s,
                        tg_username = %s,
                        gdz_user_id = %s,
                        gdz_login = %s,
                        push_sent = TRUE,
                        resolved_at = CURRENT_TIMESTAMP
                    WHERE token = %s;
                    """,
                    (tg_uid, tg_uname, u_uid, u_login, tok),
                )
                cur.execute(
                    """
                    UPDATE banka_bot_users
                    SET linked_gdz_uid = %s,
                        linked_gdz_login = %s,
                        gdz_user_id = %s,
                        gdz_login = %s,
                        last_active_at = CURRENT_TIMESTAMP
                    WHERE tg_user_id = %s;
                    """,
                    (u_uid, u_login, u_uid, u_login, tg_uid),
                )
                queue_login_alert_in_tx(
                    cur,
                    u_uid,
                    u_login,
                    event_kind=ev_kind,
                    device_model=str(req_row.get("device_model") or "Устройство"),
                    source_app=str(req_row.get("source_app") or "APK"),
                    tg_user_id=tg_uid,
                )
                return "ok", u_row, req_row


def send_shop_categories(chat_id: int, gdz_user: dict[str, Any]) -> None:
    flags = get_feature_flags()
    stars_off = flags["pay_stars_disabled_tg"]
    gram_off = flags["pay_gram_disabled_tg"]
    pricing = get_runtime_pricing()
    rate = pricing["coins_per_star"]
    disc_note = f" (скидка -{pricing['discount_pct']}%)" if pricing["discount_pct"] > 0 else ""
    stars_suffix = " — ⛔ Временно недоступно" if stars_off else ""
    gram_suffix = " — ⛔ Временно недоступно" if gram_off else ""
    text = (
        f"🛍 <b>Магазин GDZgo</b>\n"
        f"Аккаунт: <code>@{html.escape(str(gdz_user['entry_tag']))}</code>\n"
        f"Баланс монет: <b>{int(gdz_user['vault_tokens'])}</b>\n\n"
        f"Выберите способ оплаты{disc_note}:"
    )
    kb = types.InlineKeyboardMarkup(row_width=1)
    kb.add(
        types.InlineKeyboardButton(
            text=f"👑 Premium 10 дней — ⭐ {pricing['stars_10d']}{stars_suffix}",
            callback_data="buy:prem10",
        ),
        types.InlineKeyboardButton(
            text=f"👑 Premium 30 дней — ⭐ {pricing['stars_30d']}{stars_suffix}",
            callback_data="buy:prem30",
        ),
        types.InlineKeyboardButton(
            text=f"🪙 Купить монеты (1⭐ ≈ {rate:g} монет){stars_suffix}",
            callback_data="shop:coins",
        ),
        types.InlineKeyboardButton(
            text=f"🎨 Фоны профиля за ⭐{stars_suffix}",
            callback_data="shop:bgs",
        ),
        types.InlineKeyboardButton(
            text=f"💎 Оплата GRAM (Gram Wallet / @wallet){gram_suffix}",
            callback_data="shop:gram",
        ),
        types.InlineKeyboardButton(
            text="❓ О Premium (преимущества)",
            callback_data="shop:prem_info",
        ),
        types.InlineKeyboardButton(
            text="🔄 Сменить аккаунт",
            callback_data="shop:link",
        ),
    )
    bot.send_message(chat_id, text, parse_mode="HTML", reply_markup=kb)


def send_tg_auth_prompt(chat_id: int, req_row: dict[str, Any]) -> bool:
    tok = str(req_row.get("token") or "").strip()
    if not tok:
        return False
    mode = str(req_row.get("mode") or "AUTO").upper()
    dev = html.escape(str(req_row.get("device_model") or "Устройство"))
    src = html.escape(str(req_row.get("source_app") or "GDZgo"))
    c1 = html.escape(str(req_row.get("code1") or ""))
    c2 = html.escape(str(req_row.get("code2") or ""))
    gdz_login = html.escape(str(req_row.get("gdz_login") or "").lstrip("@"))

    if mode == "BIND":
        header = "🔗 <b>Закрепление аккаунта GDZgo за Telegram</b>"
        acc_line = f"👤 Аккаунт: <b>@{gdz_login}</b>\n" if gdz_login else ""
        btn_txt = f"🔗 Закрепить @{gdz_login} ({c2})" if gdz_login else f"🔗 Закрепить аккаунт ({c2})"
        desc = "Нажмите кнопку ниже, чтобы закрепить этот аккаунт за вашим Telegram для входа по 1 кнопке без пароля:"
    elif mode == "LOGIN_PINNED":
        header = "⚡ <b>Вход в закреплённый аккаунт (без пароля)</b>"
        acc_line = f"👤 Аккаунт: <b>@{gdz_login}</b>\n" if gdz_login else ""
        btn_txt = f"✅ Войти в @{gdz_login} ({c2})" if gdz_login else f"✅ Подтвердить вход ({c2})"
        desc = "Если это вы входите без пароля, нажмите кнопку ниже для мгновенного входа:"
    else:
        header = "🔐 <b>Подтверждение входа в GDZgo</b>"
        acc_line = ""
        btn_txt = f"✅ Подтвердить вход ({c2})"
        desc = "Если коды на экране и здесь совпадают и это вы, нажмите кнопку ниже:"

    kb = types.InlineKeyboardMarkup(row_width=1)
    kb.add(
        types.InlineKeyboardButton(text=btn_txt, callback_data=f"tgauth_ok:{tok}"),
        types.InlineKeyboardButton(text="❌ Отклонить", callback_data=f"tgauth_no:{tok}"),
    )
    bot.send_message(
        chat_id,
        (
            f"{header}\n\n"
            f"{acc_line}"
            f"📱 Устройство: <b>{dev}</b> ({src})\n"
            f"🔢 Код проверки (сверьте с экраном): <code>{c1}</code>\n\n"
            f"{desc}"
        ),
        parse_mode="HTML",
        reply_markup=kb,
    )
    return True


@bot.message_handler(commands=["start"])
def handle_start(message: types.Message) -> None:
    upsert_bot_user(message.from_user)
    if message.from_user:
        with state_lock:
            user_states.pop(message.from_user.id, None)
    parts = (message.text or "").strip().split(maxsplit=1)
    arg = parts[1].strip() if len(parts) > 1 else ""

    if arg.lower().startswith("tgauth_"):
        tok = arg[7:].strip()
        with db_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT * FROM banka_tg_auth_requests WHERE token = %s LIMIT 1;",
                    (tok,),
                )
                req_row = cur.fetchone()
                if req_row and str(req_row.get("status_tag") or "").upper() == "PENDING":
                    created_ms = int(req_row.get("created_ms") or 0)
                    if created_ms > 0 and (now_ms() - created_ms) > 600_000:
                        cur.execute(
                            "UPDATE banka_tg_auth_requests SET status_tag = 'EXPIRED' WHERE token = %s;",
                            (tok,),
                        )
                        req_row["status_tag"] = "EXPIRED"

        if not req_row:
            bot.send_message(
                message.chat.id,
                "❌ Запрос на вход не найден или устарел.",
                reply_markup=main_menu_markup(),
            )
            return
        st_upper = str(req_row.get("status_tag") or "").upper()
        if st_upper == "EXPIRED":
            bot.send_message(
                message.chat.id,
                "⏰ Срок действия запроса истёк. Запросите вход в приложении заново.",
                reply_markup=main_menu_markup(),
            )
            return
        if st_upper != "PENDING":
            bot.send_message(
                message.chat.id,
                f"ℹ️ Запрос уже обработан ({html.escape(st_upper)}).",
                reply_markup=main_menu_markup(),
            )
            return

        req_mode = str(req_row.get("mode") or "AUTO").upper()
        src_up = str(req_row.get("source_app") or "").strip().upper()
        flags = get_feature_flags()
        if req_mode != "BIND" and ((src_up == "APK" and flags["tg_auth_disabled_apk"]) or (src_up != "APK" and flags["tg_auth_disabled_miniapp"])):
            bot.send_message(
                message.chat.id,
                "⛔ Вход и регистрация через Telegram для этой платформы временно отключены администратором.",
                reply_markup=main_menu_markup(),
            )
            return
        expected_tg = int(req_row.get("tg_user_id") or 0)
        caller_tg = int(message.from_user.id) if message.from_user else 0
        if req_mode == "LOGIN_PINNED" and expected_tg > 0 and caller_tg != expected_tg:
            bot.send_message(
                message.chat.id,
                "⛔ Этот аккаунт закреплён за другим Telegram-профилем. Подтвердить вход может только владелец.",
                reply_markup=main_menu_markup(),
            )
            return

        try:
            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "UPDATE banka_tg_auth_requests SET push_sent = TRUE WHERE token = %s;",
                        (tok,),
                    )
        except Exception:
            pass
        send_tg_auth_prompt(message.chat.id, req_row)
        return

    if arg.lower().startswith("pay_"):
        flags = get_feature_flags()
        if flags["pay_stars_disabled_apk"] and flags["pay_stars_disabled_tg"]:
            bot.send_message(
                message.chat.id,
                "⛔ Оплата через Telegram Stars отключена администратором.",
                reply_markup=main_menu_markup(),
            )
            return
        code = arg[4:].strip().upper()
        with db_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT o.order_uid, o.pay_code, o.buyer_uid, o.buyer_login,
                           o.item_kind, o.plan_days, o.coins_amount, o.target_bg_id,
                           o.stars_amount, o.status_tag,
                           COALESCE(b.title_txt, '') AS bg_title
                    FROM banka_stars_orders o
                    LEFT JOIN banka_shop_backgrounds b ON b.bg_uid = o.target_bg_id
                    WHERE UPPER(o.pay_code) = %s
                    LIMIT 1;
                    """,
                    (code,),
                )
                order = cur.fetchone()
                if order and order["status_tag"] == "PENDING" and message.from_user:
                    cur.execute(
                        "UPDATE banka_stars_orders SET telegram_user_id = %s WHERE order_uid = %s;",
                        (message.from_user.id, order["order_uid"]),
                    )
        if not order:
            bot.send_message(
                message.chat.id,
                f"Заказ с кодом <code>{html.escape(code)}</code> не найден.",
                parse_mode="HTML",
                reply_markup=main_menu_markup(),
            )
            return
        if order["status_tag"] == "PAID":
            bot.send_message(
                message.chat.id,
                f"✅ Заказ <code>{html.escape(code)}</code> уже оплачен!",
                parse_mode="HTML",
                reply_markup=main_menu_markup(str(order.get("buyer_login") or "")),
            )
            return
        if order["status_tag"] != "PENDING":
            bot.send_message(
                message.chat.id,
                f"❌ Заказ <code>{html.escape(code)}</code> отменён. Создайте новый счёт в приложении или в боте.",
                parse_mode="HTML",
                reply_markup=main_menu_markup(str(order.get("buyer_login") or "")),
            )
            return

        if message.from_user:
            upsert_bot_user(
                message.from_user,
                linked_uid=int(order["buyer_uid"]),
                linked_login=str(order.get("buyer_login") or ""),
            )
        send_stars_invoice_for_order(message.chat.id, order)
        return

    linked = get_linked_gdz_user(message.from_user.id) if message.from_user else None
    linked_login = str(linked["entry_tag"]) if linked else ""
    bot.send_message(
        message.chat.id,
        "⭐ <b>Официальный бот GDZgo</b>\n\n"
        "• Нажмите «Оплатить в Telegram Stars» в приложении GDZgo — и счёт откроется здесь автоматически.\n"
        "• Команда <code>/gram</code> открывает оплату в <b>GRAM</b> через <b>Gram Wallet</b> или внутренний <b>@wallet</b>.\n"
        "• Закрепите аккаунт в Настройках или через <code>/link логин пароль</code>, чтобы входить без пароля по 1 кнопке, подтверждать вход с другого устройства по кнопке «🔐 Ввести код для входа» и получать уведомления о входах.\n"
        "• Чтобы открепить аккаунт от Telegram: <code>/unlink</code>\n"
        "• Либо оформляйте покупки прямо в этом боте через меню ниже.",
        parse_mode="HTML",
        reply_markup=main_menu_markup(linked_login),
    )


@bot.message_handler(commands=["code", "login"])
def handle_code_command(message: types.Message) -> None:
    upsert_bot_user(message.from_user)
    if not message.from_user:
        return
    prompt_enter_auth_code(message.chat.id, message.from_user.id)


@bot.message_handler(commands=["gram", "shop"])
def handle_gram_shop_command(message: types.Message) -> None:
    upsert_bot_user(message.from_user)
    if not message.from_user:
        return
    with state_lock:
        user_states.pop(message.from_user.id, None)
    gdz_user = get_linked_gdz_user(message.from_user.id)
    if not gdz_user:
        with state_lock:
            user_states[message.from_user.id] = {"step": "WAIT_LOGIN"}
        bot.send_message(
            message.chat.id,
            "Сначала укажите ваш логин (<code>@login</code>) из приложения GDZgo:",
            parse_mode="HTML",
        )
        return
    if gdz_user["ban_flag"]:
        bot.send_message(message.chat.id, "⛔ Этот аккаунт GDZgo заблокирован.")
        return
    if (message.text or "").strip().lower().startswith("/gram"):
        send_gram_shop_categories(message.chat.id, gdz_user)
    else:
        send_shop_categories(message.chat.id, gdz_user)


@bot.message_handler(commands=["link"])
def handle_link_command(message: types.Message) -> None:
    upsert_bot_user(message.from_user)
    if not message.from_user:
        return
    with state_lock:
        user_states.pop(message.from_user.id, None)
    parts = (message.text or "").strip().split(maxsplit=2)
    if len(parts) < 3:
        bot.send_message(
            message.chat.id,
            "Чтобы закрепить аккаунт GDZgo за вашим Telegram (для входа без пароля и уведомлений о входах), отправьте:\n"
            "<code>/link ваш_логин ваш_пароль</code>",
            parse_mode="HTML",
        )
        return
    login_in = parts[1].strip().lstrip("@")
    pass_in = parts[2].strip()
    try:
        bot.delete_message(message.chat.id, message.message_id)
    except Exception:
        pass

    with db_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT rec_uid, entry_tag, cipher_key, COALESCE(ban_flag, FALSE) AS ban_flag
                FROM banka_profiles_vault
                WHERE LOWER(entry_tag) = LOWER(%s)
                LIMIT 1;
                """,
                (login_in,),
            )
            u_row = cur.fetchone()
            if not u_row or not verify_gdz_password(pass_in, str(u_row.get("cipher_key") or "")):
                bot.send_message(message.chat.id, "❌ Неверный логин или пароль аккаунта GDZgo.")
                return
            if u_row.get("ban_flag"):
                bot.send_message(message.chat.id, "⛔ Этот аккаунт заблокирован в GDZgo.")
                return
            target_uid = int(u_row["rec_uid"])
            cur.execute(
                "UPDATE banka_profiles_vault SET tg_user_id = NULL WHERE tg_user_id = %s AND rec_uid <> %s;",
                (message.from_user.id, target_uid),
            )
            cur.execute(
                "UPDATE banka_profiles_vault SET tg_user_id = %s WHERE rec_uid = %s;",
                (message.from_user.id, target_uid),
            )
            cur.execute(
                """
                UPDATE banka_bot_users
                SET linked_gdz_uid = %s,
                    linked_gdz_login = %s,
                    gdz_user_id = %s,
                    gdz_login = %s,
                    last_active_at = CURRENT_TIMESTAMP
                WHERE tg_user_id = %s;
                """,
                (
                    target_uid,
                    str(u_row["entry_tag"]),
                    target_uid,
                    str(u_row["entry_tag"]),
                    message.from_user.id,
                ),
            )
    bot.send_message(
        message.chat.id,
        f"✅ Аккаунт <code>@{html.escape(str(u_row['entry_tag']))}</code> закреплён за этим Telegram!\n"
        "Теперь вы можете входить в него без пароля по 1 кнопке и получать уведомления о каждом входе.",
        parse_mode="HTML",
        reply_markup=main_menu_markup(str(u_row["entry_tag"])),
    )


@bot.message_handler(commands=["unlink"])
def handle_unlink_command(message: types.Message) -> None:
    upsert_bot_user(message.from_user)
    if not message.from_user:
        return
    with state_lock:
        user_states.pop(message.from_user.id, None)
    tg_uid = int(message.from_user.id)
    with db_connect() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE banka_profiles_vault SET tg_user_id = NULL WHERE tg_user_id = %s;", (tg_uid,))
            cur.execute(
                "UPDATE banka_bot_users SET linked_gdz_uid = 0, linked_gdz_login = '', gdz_user_id = 0, gdz_login = '' WHERE tg_user_id = %s;",
                (tg_uid,),
            )
    bot.send_message(
        message.chat.id,
        "🔓 Закрепление аккаунта GDZgo за вашим Telegram снято.",
        reply_markup=main_menu_markup(),
    )


@bot.callback_query_handler(func=lambda c: True)
def handle_callback(call: types.CallbackQuery) -> None:
    upsert_bot_user(call.from_user)
    data = (call.data or "").strip()
    chat_id = call.message.chat.id if call.message else call.from_user.id

    if data == "tgauth:enter_code":
        bot.answer_callback_query(call.id)
        prompt_enter_auth_code(chat_id, call.from_user.id)
        return

    if data == "tgauth:cancel_input":
        with state_lock:
            user_states.pop(call.from_user.id, None)
        bot.answer_callback_query(call.id, "Отменено")
        if call.message:
            try:
                bot.edit_message_reply_markup(chat_id, call.message.message_id, reply_markup=None)
            except Exception:
                pass
        linked = get_linked_gdz_user(call.from_user.id)
        bot.send_message(
            chat_id,
            "❌ Ввод кода для входа отменён.",
            reply_markup=main_menu_markup(str(linked["entry_tag"]) if linked else ""),
        )
        return

    if data.startswith("tgauth_ok:"):
        tok = data.split(":", 1)[1].strip()
        try:
            status_res, u_row, _ = confirm_tg_auth_request_in_tx(
                call.from_user,
                token=tok,
                require_bound_for_auto=False,
            )
        except Exception as err:
            print(f"tgauth_ok error: {err}")
            bot.answer_callback_query(call.id, "Ошибка сервера при подтверждении", show_alert=True)
            return

        if status_res == "ok_bind" and u_row:
            bot.answer_callback_query(call.id, "🔗 Аккаунт закреплён за Telegram!")
            if call.message:
                try:
                    bot.edit_message_reply_markup(chat_id, call.message.message_id, reply_markup=None)
                except Exception:
                    pass
            u_login_str = str(u_row.get("entry_tag") or "")
            bot.send_message(
                chat_id,
                f"🔗 <b>Аккаунт <code>@{html.escape(u_login_str)}</code> успешно закреплён за вашим Telegram!</b>\n"
                "Теперь при входе (в том числе если забыли пароль) вы можете войти в 1 клик без пароля через Telegram.",
                parse_mode="HTML",
                reply_markup=main_menu_markup(u_login_str),
            )
        elif status_res == "ok" and u_row:
            bot.answer_callback_query(call.id, "✅ Вход подтверждён!")
            if call.message:
                try:
                    bot.edit_message_reply_markup(chat_id, call.message.message_id, reply_markup=None)
                except Exception:
                    pass
            u_login_str = str(u_row.get("entry_tag") or "")
            bot.send_message(
                chat_id,
                f"✅ <b>Вход в аккаунт <code>@{html.escape(u_login_str)}</code> подтверждён!</b>\n"
                "Вернитесь в приложение GDZgo — авторизация завершится автоматически.",
                parse_mode="HTML",
                reply_markup=main_menu_markup(u_login_str),
            )
        elif status_res == "banned":
            bot.answer_callback_query(call.id, "⛔ Этот аккаунт GDZgo заблокирован", show_alert=True)
        elif status_res == "auth_disabled":
            bot.answer_callback_query(call.id, "⛔ Вход через Telegram отключён администратором", show_alert=True)
        elif status_res == "wrong_tg":
            bot.answer_callback_query(call.id, "⛔ Этот аккаунт закреплён за другим Telegram", show_alert=True)
        elif status_res == "expired":
            bot.answer_callback_query(call.id, "⏰ Срок действия запроса истёк", show_alert=True)
        else:
            bot.answer_callback_query(call.id, "Запрос уже обработан или не найден")
        return

    if data.startswith("tgauth_no:"):
        tok = data.split(":", 1)[1].strip()
        rejected = False
        try:
            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE banka_tg_auth_requests
                        SET status_tag = 'CANCELLED',
                            resolved_at = CURRENT_TIMESTAMP
                        WHERE token = %s AND status_tag = 'PENDING'
                        RETURNING token;
                        """,
                        (tok,),
                    )
                    rejected = cur.fetchone() is not None
        except Exception:
            rejected = False
        bot.answer_callback_query(call.id, "Вход отклонён" if rejected else "Запрос не активен")
        if rejected and call.message:
            try:
                bot.edit_message_reply_markup(chat_id, call.message.message_id, reply_markup=None)
            except Exception:
                pass
            bot.send_message(chat_id, "❌ <b>Запрос на вход в GDZgo отклонён.</b>", parse_mode="HTML")
        return

    if data.startswith("cancel_order:"):
        try:
            order_uid = int(data.split(":", 1)[1])
        except ValueError:
            bot.answer_callback_query(call.id, "Некорректный заказ")
            return
        with db_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE banka_stars_orders
                    SET status_tag = 'CANCELLED'
                    WHERE order_uid = %s AND status_tag = 'PENDING'
                    RETURNING order_uid;
                    """,
                    (order_uid,),
                )
                cancelled = cur.fetchone()
        delete_uncleaned_invoices_for_order(order_uid)
        if call.message:
            try:
                bot.delete_message(chat_id, call.message.message_id)
            except Exception:
                pass
        if cancelled:
            bot.answer_callback_query(call.id, "Заказ и счёт отменены")
            bot.send_message(chat_id, "❌ Оплата отменена, счёт в боте аннулирован.")
        else:
            bot.answer_callback_query(call.id, "Счёт уже закрыт")
        return

    if data == "shop:link":
        with state_lock:
            user_states[call.from_user.id] = {"step": "WAIT_LOGIN"}
        bot.answer_callback_query(call.id)
        bot.send_message(
            chat_id,
            "Введите ваш логин (<code>@login</code>) из приложения GDZgo:",
            parse_mode="HTML",
        )
        return

    if data == "shop:menu":
        bot.answer_callback_query(call.id)
        gdz_user = get_linked_gdz_user(call.from_user.id)
        if not gdz_user:
            with state_lock:
                user_states[call.from_user.id] = {"step": "WAIT_LOGIN"}
            bot.send_message(
                chat_id,
                "Сначала укажите ваш логин (<code>@login</code>) из приложения GDZgo:",
                parse_mode="HTML",
            )
            return
        if gdz_user["ban_flag"]:
            bot.send_message(chat_id, "⛔ Этот аккаунт GDZgo заблокирован.")
            return
        send_shop_categories(chat_id, gdz_user)
        return

    if data == "notif:menu" or data in ("notif:toggle_chats", "notif:toggle_support", "notif:mute_chats", "notif:mute_support"):
        bound_u = get_bound_gdz_user(call.from_user.id) or get_linked_gdz_user(call.from_user.id)
        if not bound_u:
            bot.answer_callback_query(
                call.id,
                "Сначала закрепите аккаунт GDZgo в настройках или через вход по Telegram",
                show_alert=True,
            )
            return
        uid_b = int(bound_u["rec_uid"])
        with db_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT rec_uid, entry_tag, rank_badge, perms_json,
                           COALESCE(notify_chats_tg, TRUE) AS notify_chats_tg,
                           COALESCE(notify_support_tg, TRUE) AS notify_support_tg
                    FROM banka_profiles_vault
                    WHERE rec_uid = %s;
                    """,
                    (uid_b,),
                )
                prof = cur.fetchone()
                if not prof:
                    bot.answer_callback_query(call.id, "Профиль не найден", show_alert=True)
                    return
                cur_chats = bool(prof["notify_chats_tg"])
                cur_supp = bool(prof["notify_support_tg"])
                if data == "notif:toggle_chats":
                    cur_chats = not cur_chats
                    cur.execute("UPDATE banka_profiles_vault SET notify_chats_tg = %s WHERE rec_uid = %s;", (cur_chats, uid_b))
                    bot.answer_callback_query(call.id, "Уведомления чатов включены 🔔" if cur_chats else "Уведомления чатов отключены 🔕")
                elif data == "notif:mute_chats":
                    cur_chats = False
                    cur.execute("UPDATE banka_profiles_vault SET notify_chats_tg = FALSE WHERE rec_uid = %s;", (uid_b,))
                    bot.answer_callback_query(call.id, "🔕 Уведомления о сообщениях в чатах отключены")
                    if call.message:
                        try:
                            bot.edit_message_reply_markup(chat_id, call.message.message_id, reply_markup=None)
                        except Exception:
                            pass
                    return
                elif data == "notif:toggle_support":
                    cur_supp = not cur_supp
                    cur.execute("UPDATE banka_profiles_vault SET notify_support_tg = %s WHERE rec_uid = %s;", (cur_supp, uid_b))
                    bot.answer_callback_query(call.id, "Уведомления о жалобах включены 🔔" if cur_supp else "Уведомления о жалобах отключены 🔕")
                elif data == "notif:mute_support":
                    cur_supp = False
                    cur.execute("UPDATE banka_profiles_vault SET notify_support_tg = FALSE WHERE rec_uid = %s;", (uid_b,))
                    bot.answer_callback_query(call.id, "🔕 Уведомления о жалобах отключены")
                    if call.message:
                        try:
                            bot.edit_message_reply_markup(chat_id, call.message.message_id, reply_markup=None)
                        except Exception:
                            pass
                    return
                else:
                    bot.answer_callback_query(call.id)

        role_u = str(prof.get("rank_badge") or "STUDENT").upper()
        perms_u: dict[str, Any] = {}
        try:
            perms_u = json.loads(prof.get("perms_json") or "{}")
            if not isinstance(perms_u, dict):
                perms_u = {}
        except Exception:
            perms_u = {}
        is_staff_support = role_u == "ADMIN" or (
            role_u == "MODERATOR" and (bool(perms_u.get("answerSupportTickets")) or bool(perms_u.get("viewTechSupport")))
        )
        kb = types.InlineKeyboardMarkup(row_width=1)
        kb.add(
            types.InlineKeyboardButton(
                text=f"{'🔔' if cur_chats else '🔕'} Чаты: {'Включены' if cur_chats else 'Отключены'}",
                callback_data="notif:toggle_chats",
            )
        )
        kb.add(
            types.InlineKeyboardButton(
                text=f"{'🔔' if cur_supp else '🔕'} {'Жалобы и статусы' if is_staff_support else 'Статус моих жалоб'}: {'Включены' if cur_supp else 'Отключены'}",
                callback_data="notif:toggle_support",
            )
        )
        kb.add(types.InlineKeyboardButton(text="⬅️ Главное меню", callback_data="shop:menu"))
        supp_line = (
            f"• Новые жалобы и статусы: <b>{'Включены' if cur_supp else 'Отключены'}</b>\n"
            if is_staff_support
            else f"• Статус ваших жалоб: <b>{'Включены' if cur_supp else 'Отключены'}</b>\n"
        )
        msg_txt = (
            f"🔔 <b>Настройки уведомлений в Telegram</b>\n"
            f"Аккаунт: <code>@{html.escape(str(prof['entry_tag']))}</code>\n\n"
            f"• Чаты: <b>{'Включены' if cur_chats else 'Отключены'}</b>\n"
            f"{supp_line}"
        )
        if call.message and data.startswith("notif:toggle_"):
            try:
                bot.edit_message_text(msg_txt, chat_id, call.message.message_id, parse_mode="HTML", reply_markup=kb)
                return
            except Exception:
                pass
        bot.send_message(chat_id, msg_txt, parse_mode="HTML", reply_markup=kb)
        return

    gdz_user = get_linked_gdz_user(call.from_user.id)
    if not gdz_user:
        bot.answer_callback_query(call.id, "Сначала привяжите аккаунт GDZgo", show_alert=True)
        return
    if gdz_user["ban_flag"]:
        bot.answer_callback_query(call.id, "Аккаунт заблокирован", show_alert=True)
        return

    pricing = get_runtime_pricing()
    flags = get_feature_flags()
    if data in ("buy:prem10", "buy:prem30", "shop:coins", "shop:coins_custom", "shop:bgs") or data.startswith(("buy:coins:", "buy:bg:")):
        if flags["pay_stars_disabled_tg"]:
            bot.answer_callback_query(call.id, "⛔ Оплата через Telegram Stars в Telegram отключена администратором", show_alert=True)
            return
    if data in ("shop:gram", "buy:gram:prem10", "buy:gram:prem30", "shop:gram_coins", "shop:gram_coins_custom", "shop:gram_bgs") or data.startswith(("buy:gram:coins:", "buy:gram:bg:")):
        if flags["pay_gram_disabled_tg"]:
            bot.answer_callback_query(call.id, "⛔ Оплата через GRAM в Telegram отключена администратором", show_alert=True)
            return

    if data == "shop:prem_info":
        bot.answer_callback_query(call.id)
        kb = types.InlineKeyboardMarkup(row_width=1)
        kb.add(types.InlineKeyboardButton(text="⬅️ Назад в магазин", callback_data="shop:menu"))
        bot.send_message(
            chat_id,
            "👑 <b>Что даёт GDZgo Premium:</b>\n\n"
            "1️⃣ <b>Доступ к ответам с пометкой Premium</b> — открывайте закрытые материалы и решения сразу без траты монет.\n"
            "2️⃣ <b>Цветной ник</b> — выбирайте двухцветный градиент ника в профиле и чатах.\n"
            "3️⃣ <b>+3 монеты каждый день</b> — при нахождении в приложении от 3 минут в день.\n"
            "4️⃣ <b>Приоритетный ответ в жалобах</b> — ваши обращения всегда в самом верху списка с красной меткой <b>!</b>.",
            parse_mode="HTML",
            reply_markup=kb,
        )
        return

    if data == "buy:prem10":
        bot.answer_callback_query(call.id)
        order = create_order_for_tg_buyer(
            gdz_user,
            call.from_user.id,
            "PREMIUM_10",
            plan_days=10,
            stars_amount=pricing["stars_10d"],
        )
        send_stars_invoice_for_order(chat_id, order)
        return

    if data == "buy:prem30":
        bot.answer_callback_query(call.id)
        order = create_order_for_tg_buyer(
            gdz_user,
            call.from_user.id,
            "PREMIUM_30",
            plan_days=30,
            stars_amount=pricing["stars_30d"],
        )
        send_stars_invoice_for_order(chat_id, order)
        return

    if data == "shop:coins":
        bot.answer_callback_query(call.id)
        kb = types.InlineKeyboardMarkup(row_width=2)
        for s_amt in (10, 25, 50, 100, 250):
            coins = max(1, int(s_amt * pricing["coins_per_star"] + 0.5))
            kb.add(
                types.InlineKeyboardButton(
                    text=f"⭐ {s_amt} → 🪙 {coins}",
                    callback_data=f"buy:coins:{s_amt}",
                )
            )
        kb.add(types.InlineKeyboardButton(text="✏️ Ввести свою сумму ⭐", callback_data="shop:coins_custom"))
        kb.add(types.InlineKeyboardButton(text="⬅️ Назад", callback_data="shop:menu"))
        bot.send_message(
            chat_id,
            f"🪙 <b>Покупка монет</b>\nКурс: 1 ⭐ ≈ {pricing['coins_per_star']:g} монет.",
            parse_mode="HTML",
            reply_markup=kb,
        )
        return

    if data == "shop:coins_custom":
        bot.answer_callback_query(call.id)
        with state_lock:
            user_states[call.from_user.id] = {"step": "WAIT_COINS_STARS"}
        bot.send_message(chat_id, "Введите количество Stars ⭐ (целое число больше 0):")
        return

    if data.startswith("buy:coins:"):
        try:
            s_amt = max(1, int(data.split(":")[2]))
        except ValueError:
            bot.answer_callback_query(call.id, "Ошибка суммы")
            return
        bot.answer_callback_query(call.id)
        coins = max(1, int(s_amt * pricing["coins_per_star"] + 0.5))
        order = create_order_for_tg_buyer(
            gdz_user,
            call.from_user.id,
            "COINS",
            coins_amount=coins,
            stars_amount=s_amt,
        )
        send_stars_invoice_for_order(chat_id, order)
        return

    if data == "shop:bgs":
        bot.answer_callback_query(call.id)
        ts = now_ms()
        with db_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT b.bg_uid, b.title_txt, COALESCE(b.price_stars, 0) AS price_stars,
                           COALESCE(b.discount_pct, 0) AS discount_pct,
                           COALESCE(b.is_limited, FALSE) AS is_limited,
                           b.max_qty, COALESCE(b.sold_count, 0) AS sold_count,
                           b.expires_ms, b.publish_at_ms
                    FROM banka_shop_backgrounds b
                    WHERE COALESCE(b.is_active, TRUE) = TRUE
                      AND COALESCE(b.price_stars, 0) > 0
                      AND (b.publish_at_ms IS NULL OR b.publish_at_ms <= %s)
                      AND NOT EXISTS (
                          SELECT 1 FROM banka_user_backgrounds ub
                          WHERE ub.owner_uid = %s AND ub.bg_uid = b.bg_uid
                      )
                    ORDER BY b.bg_uid DESC
                    LIMIT 25;
                    """,
                    (ts, gdz_user["rec_uid"]),
                )
                bgs = cur.fetchall()

        kb = types.InlineKeyboardMarkup(row_width=1)
        count_added = 0
        for bg in bgs:
            is_lim = bool(bg["is_limited"])
            if is_lim and bg["expires_ms"] is not None and ts >= int(bg["expires_ms"]):
                continue
            if is_lim and bg["max_qty"] is not None and int(bg["max_qty"]) > 0 and int(bg["sold_count"]) >= int(bg["max_qty"]):
                continue
            raw_s = int(bg["price_stars"])
            disc = max(0, min(99, int(bg["discount_pct"])))
            eff_s = max(1, int(math.ceil(raw_s * (100 - disc) / 100.0))) if disc > 0 else raw_s
            tag = " [Лимит]" if is_lim else ""
            kb.add(
                types.InlineKeyboardButton(
                    text=f"🎨 {bg['title_txt']}{tag} — ⭐ {eff_s}",
                    callback_data=f"buy:bg:{bg['bg_uid']}",
                )
            )
            count_added += 1

        kb.add(types.InlineKeyboardButton(text="⬅️ Назад", callback_data="shop:menu"))
        if count_added == 0:
            bot.send_message(chat_id, "Нет доступных для покупки фонов за ⭐ (возможно, все уже куплены).", reply_markup=kb)
        else:
            bot.send_message(chat_id, "🎨 <b>Доступные фоны за Stars ⭐:</b>", parse_mode="HTML", reply_markup=kb)
        return

    if data.startswith("buy:bg:"):
        try:
            bg_uid = int(data.split(":")[2])
        except ValueError:
            bot.answer_callback_query(call.id, "Некорректный фон")
            return
        ts = now_ms()
        with db_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT bg_uid, title_txt, COALESCE(price_stars, 0) AS price_stars,
                           COALESCE(discount_pct, 0) AS discount_pct,
                           COALESCE(is_limited, FALSE) AS is_limited,
                           max_qty, COALESCE(sold_count, 0) AS sold_count,
                           expires_ms, publish_at_ms, COALESCE(is_active, TRUE) AS is_active
                    FROM banka_shop_backgrounds
                    WHERE bg_uid = %s;
                    """,
                    (bg_uid,),
                )
                bg = cur.fetchone()
                cur.execute(
                    "SELECT 1 FROM banka_user_backgrounds WHERE owner_uid = %s AND bg_uid = %s;",
                    (gdz_user["rec_uid"], bg_uid),
                )
                owned = cur.fetchone() is not None
        if not bg or not bg["is_active"] or int(bg["price_stars"]) <= 0:
            bot.answer_callback_query(call.id, "Фон недоступен", show_alert=True)
            return
        if owned:
            bot.answer_callback_query(call.id, "Этот фон уже у вас в коллекции", show_alert=True)
            return
        if bg["publish_at_ms"] is not None and int(bg["publish_at_ms"]) > ts:
            bot.answer_callback_query(call.id, "Фон ещё не вышел в продажу", show_alert=True)
            return
        if bg["is_limited"]:
            if bg["expires_ms"] is not None and ts >= int(bg["expires_ms"]):
                bot.answer_callback_query(call.id, "Срок продажи лимитного фона истёк", show_alert=True)
                return
            if bg["max_qty"] is not None and int(bg["max_qty"]) > 0 and int(bg["sold_count"]) >= int(bg["max_qty"]):
                bot.answer_callback_query(call.id, "Тираж лимитного фона раскуплен", show_alert=True)
                return
        disc = max(0, min(99, int(bg["discount_pct"])))
        eff_s = max(1, int(math.ceil(int(bg["price_stars"]) * (100 - disc) / 100.0))) if disc > 0 else int(bg["price_stars"])
        bot.answer_callback_query(call.id)
        order = create_order_for_tg_buyer(
            gdz_user,
            call.from_user.id,
            "BACKGROUND",
            target_bg_id=bg_uid,
            stars_amount=eff_s,
        )
        send_stars_invoice_for_order(chat_id, order)
        return

    if data == "shop:gram":
        bot.answer_callback_query(call.id)
        send_gram_shop_categories(chat_id, gdz_user)
        return

    if data == "buy:gram:prem10":
        bot.answer_callback_query(call.id)
        ord_g, err = create_gram_order_for_tg_buyer(gdz_user, "PREMIUM", plan_days=10)
        if err or not ord_g:
            bot.send_message(chat_id, f"❌ {err or 'Ошибка создания заказа'}")
        else:
            send_gram_invoice_for_order(chat_id, ord_g)
        return

    if data == "buy:gram:prem30":
        bot.answer_callback_query(call.id)
        ord_g, err = create_gram_order_for_tg_buyer(gdz_user, "PREMIUM", plan_days=30)
        if err or not ord_g:
            bot.send_message(chat_id, f"❌ {err or 'Ошибка создания заказа'}")
        else:
            send_gram_invoice_for_order(chat_id, ord_g)
        return

    if data == "shop:gram_coins":
        bot.answer_callback_query(call.id)
        gp = get_runtime_gram_pricing()
        kb = types.InlineKeyboardMarkup(row_width=2)
        for c_amt in (50, 150, 300, 600, 1200):
            rub = max(MIN_TEST_RUB, c_amt / gp["coins_per_rub"])
            g_str = gram_str_from_nano(nano_from_gram(rub / gp["gram_rub_rate"]))
            kb.add(types.InlineKeyboardButton(text=f"🪙 {c_amt} → {g_str} GRAM", callback_data=f"buy:gram:coins:{c_amt}"))
        kb.add(types.InlineKeyboardButton(text="✏️ Ввести своё кол-во монет", callback_data="shop:gram_coins_custom"))
        kb.add(types.InlineKeyboardButton(text="⬅️ Назад", callback_data="shop:gram"))
        bot.send_message(
            chat_id,
            f"🪙 <b>Покупка монет за GRAM</b>\nКурс: {gp['coins_per_rub']:g} 🪙 за 1 ₽ (1 GRAM ≈ {gp['gram_rub_rate']:g} ₽):",
            parse_mode="HTML",
            reply_markup=kb,
        )
        return

    if data == "shop:gram_coins_custom":
        bot.answer_callback_query(call.id)
        with state_lock:
            user_states[call.from_user.id] = {"step": "WAIT_COINS_GRAM"}
        bot.send_message(chat_id, "Введите количество монет 🪙 для покупки за GRAM (целое число от 10 до 50000):")
        return

    if data.startswith("buy:gram:coins:"):
        try:
            c_amt = max(1, int(data.split(":")[3]))
        except Exception:
            bot.answer_callback_query(call.id, "Ошибка суммы")
            return
        bot.answer_callback_query(call.id)
        ord_g, err = create_gram_order_for_tg_buyer(gdz_user, "COINS", coins_amount=c_amt)
        if err or not ord_g:
            bot.send_message(chat_id, f"❌ {err or 'Ошибка создания заказа'}")
        else:
            send_gram_invoice_for_order(chat_id, ord_g)
        return

    if data == "shop:gram_bgs":
        bot.answer_callback_query(call.id)
        gp = get_runtime_gram_pricing()
        ts = now_ms()
        with db_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT b.bg_uid, b.title_txt, COALESCE(b.price_rub, 0) AS price_rub,
                           COALESCE(b.discount_pct, 0) AS discount_pct,
                           COALESCE(b.is_limited, FALSE) AS is_limited,
                           b.max_qty, COALESCE(b.sold_count, 0) AS sold_count,
                           b.expires_ms, b.publish_at_ms
                    FROM banka_shop_backgrounds b
                    WHERE COALESCE(b.is_active, TRUE) = TRUE
                      AND COALESCE(b.price_rub, 0) > 0
                      AND (b.publish_at_ms IS NULL OR b.publish_at_ms <= %s)
                      AND NOT EXISTS (
                          SELECT 1 FROM banka_user_backgrounds ub
                          WHERE ub.owner_uid = %s AND ub.bg_uid = b.bg_uid
                      )
                    ORDER BY b.bg_uid DESC
                    LIMIT 25;
                    """,
                    (ts, gdz_user["rec_uid"]),
                )
                bgs = cur.fetchall()
        kb = types.InlineKeyboardMarkup(row_width=1)
        added = 0
        for bg in bgs:
            is_lim = bool(bg["is_limited"])
            if is_lim and bg["expires_ms"] is not None and ts >= int(bg["expires_ms"]):
                continue
            if is_lim and bg["max_qty"] is not None and int(bg["max_qty"]) > 0 and int(bg["sold_count"]) >= int(bg["max_qty"]):
                continue
            disc = max(0, min(99, int(bg["discount_pct"])))
            rub_eff = calc_discount_val(float(bg["price_rub"]), disc, MIN_TEST_RUB)
            g_str = gram_str_from_nano(nano_from_gram(rub_eff / gp["gram_rub_rate"]))
            kb.add(types.InlineKeyboardButton(text=f"🎨 {bg['title_txt']} — {g_str} GRAM", callback_data=f"buy:gram:bg:{bg['bg_uid']}"))
            added += 1
        kb.add(types.InlineKeyboardButton(text="⬅️ Назад", callback_data="shop:gram"))
        if added == 0:
            bot.send_message(chat_id, "Нет доступных фонов для покупки за GRAM.", reply_markup=kb)
        else:
            bot.send_message(chat_id, "🎨 <b>Фоны профиля за GRAM (TON):</b>", parse_mode="HTML", reply_markup=kb)
        return

    if data.startswith("buy:gram:bg:"):
        try:
            bg_uid = int(data.split(":")[3])
        except Exception:
            bot.answer_callback_query(call.id, "Некорректный фон")
            return
        bot.answer_callback_query(call.id)
        ord_g, err = create_gram_order_for_tg_buyer(gdz_user, "BACKGROUND", target_bg_id=bg_uid)
        if err or not ord_g:
            bot.send_message(chat_id, f"❌ {err or 'Ошибка создания заказа'}")
        else:
            send_gram_invoice_for_order(chat_id, ord_g)
        return

    if data.startswith("gram_check:"):
        try:
            oid = int(data.split(":", 1)[1])
        except Exception:
            bot.answer_callback_query(call.id, "Некорректный заказ")
            return
        paid, ord_row, msg_txt = verify_and_fulfill_gram_order(oid, expected_buyer_uid=int(gdz_user["rec_uid"]))
        bot.answer_callback_query(call.id, msg_txt[:190], show_alert=not paid)
        if paid and ord_row:
            if call.message:
                try:
                    bot.edit_message_reply_markup(chat_id, call.message.message_id, reply_markup=None)
                except Exception:
                    pass
            bot.send_message(
                chat_id,
                f"✅ <b>Оплата GRAM подтверждена!</b>\n{html.escape(describe_gram_order(ord_row))}\n"
                f"Аккаунт GDZgo: <code>@{html.escape(str(gdz_user['entry_tag']))}</code>",
                parse_mode="HTML",
                reply_markup=main_menu_markup(str(gdz_user["entry_tag"])),
            )
        return

    if data.startswith("gram_sbx:"):
        try:
            oid = int(data.split(":", 1)[1])
        except Exception:
            bot.answer_callback_query(call.id, "Некорректный заказ")
            return
        paid, ord_row, msg_txt = sandbox_pay_gram_order(oid, expected_buyer_uid=int(gdz_user["rec_uid"]))
        bot.answer_callback_query(call.id, msg_txt[:190], show_alert=not paid)
        if paid and ord_row:
            if call.message:
                try:
                    bot.edit_message_reply_markup(chat_id, call.message.message_id, reply_markup=None)
                except Exception:
                    pass
            bot.send_message(
                chat_id,
                f"✅ <b>Sandbox-оплата GRAM выполнена!</b>\n{html.escape(describe_gram_order(ord_row))}\n"
                f"Аккаунт GDZgo: <code>@{html.escape(str(gdz_user['entry_tag']))}</code>",
                parse_mode="HTML",
                reply_markup=main_menu_markup(str(gdz_user["entry_tag"])),
            )
        return

    if data.startswith("gram_cancel:"):
        try:
            oid = int(data.split(":", 1)[1])
        except Exception:
            bot.answer_callback_query(call.id, "Некорректный заказ")
            return
        with db_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE banka_crypto_orders SET status_tag='CANCELLED' WHERE order_uid=%s AND buyer_uid=%s AND status_tag='PENDING' RETURNING order_uid;",
                    (oid, int(gdz_user["rec_uid"])),
                )
                cancelled = cur.fetchone() is not None
        if call.message:
            try:
                bot.delete_message(chat_id, call.message.message_id)
            except Exception:
                pass
        bot.answer_callback_query(call.id, "Заказ отменён" if cancelled else "Заказ уже закрыт")
        return

    bot.answer_callback_query(call.id)


@bot.message_handler(content_types=["text"])
def handle_text(message: types.Message) -> None:
    upsert_bot_user(message.from_user)
    if not message.from_user:
        return
    uid = message.from_user.id
    text = (message.text or "").strip()

    with state_lock:
        st = user_states.get(uid)

    if st and st.get("step") == "WAIT_TG_AUTH_CODE":
        clean_digits = re.sub(r"[\s\-]+", "", text)
        if clean_digits.lower() in ("отмена", "cancel", "/cancel"):
            with state_lock:
                user_states.pop(uid, None)
            linked = get_linked_gdz_user(uid)
            bot.send_message(
                message.chat.id,
                "❌ Ввод кода для входа отменён.",
                reply_markup=main_menu_markup(str(linked["entry_tag"]) if linked else ""),
            )
            return
        if not (clean_digits.isdigit() and len(clean_digits) == 6):
            bot.send_message(
                message.chat.id,
                "Введите ровно <b>6 цифр</b> кода с экрана входа (например: <code>482910</code>) или нажмите «Отмена»:",
                parse_mode="HTML",
                reply_markup=tgauth_cancel_input_markup(),
            )
            return
        try:
            status_res, u_row, req_row = confirm_tg_auth_request_in_tx(
                message.from_user,
                code=clean_digits,
                require_bound_for_auto=True,
            )
        except Exception as err:
            print(f"WAIT_TG_AUTH_CODE error: {err}")
            bot.send_message(
                message.chat.id,
                "❌ Ошибка сервера при проверке кода. Попробуйте ещё раз:",
                reply_markup=tgauth_cancel_input_markup(),
            )
            return

        if status_res in ("ok", "ok_bind") and u_row:
            with state_lock:
                user_states.pop(uid, None)
            u_login_str = str(u_row.get("entry_tag") or "")
            dev_str = html.escape(str((req_row or {}).get("device_model") or "Устройство"))
            src_str = html.escape(str((req_row or {}).get("source_app") or "GDZgo"))
            title_line = (
                f"🔗 <b>Аккаунт <code>@{html.escape(u_login_str)}</code> закреплён за вашим Telegram!</b>"
                if status_res == "ok_bind"
                else f"✅ <b>Вход в аккаунт <code>@{html.escape(u_login_str)}</code> подтверждён!</b>"
            )
            bot.send_message(
                message.chat.id,
                f"{title_line}\n\n"
                f"📱 Устройство: <b>{dev_str}</b> ({src_str})\n"
                f"Теперь устройство автоматически войдёт в приложение GDZgo!",
                parse_mode="HTML",
                reply_markup=main_menu_markup(u_login_str),
            )
        elif status_res == "not_bound":
            with state_lock:
                user_states.pop(uid, None)
            bot.send_message(
                message.chat.id,
                "🔗 <b>К вашему Telegram ещё не привязан аккаунт GDZgo.</b>\n"
                "Сначала закрепите аккаунт через <code>/link ваш_логин ваш_пароль</code> или в Настройках приложения.",
                parse_mode="HTML",
                reply_markup=main_menu_markup(),
            )
        elif status_res == "banned":
            with state_lock:
                user_states.pop(uid, None)
            bot.send_message(
                message.chat.id,
                "⛔ Этот аккаунт GDZgo заблокирован.",
                reply_markup=main_menu_markup(),
            )
        elif status_res == "auth_disabled":
            with state_lock:
                user_states.pop(uid, None)
            bot.send_message(
                message.chat.id,
                "⛔ Вход через Telegram для этой платформы временно отключён администратором.",
                reply_markup=main_menu_markup(),
            )
        elif status_res == "wrong_tg":
            bot.send_message(
                message.chat.id,
                "⛔ Этот код относится к аккаунту, закреплённому за другим Telegram-профилем. Проверьте код и попробуйте другой:",
                reply_markup=tgauth_cancel_input_markup(),
            )
        elif status_res == "expired":
            bot.send_message(
                message.chat.id,
                "⏰ Срок действия этого кода истёк. Запросите новый код в приложении и введите его сюда:",
                reply_markup=tgauth_cancel_input_markup(),
            )
        elif status_res == "already":
            bot.send_message(
                message.chat.id,
                "ℹ️ Этот код уже был использован или отменён. Запросите новый код в приложении и введите его сюда:",
                reply_markup=tgauth_cancel_input_markup(),
            )
        else:
            bot.send_message(
                message.chat.id,
                f"❌ Активный запрос с кодом <code>{html.escape(clean_digits)}</code> не найден. "
                "Проверьте 6 цифр на экране приложения и введите снова:",
                parse_mode="HTML",
                reply_markup=tgauth_cancel_input_markup(),
            )
        return

    if st and st.get("step") == "WAIT_LOGIN":
        gdz_user = find_gdz_user_by_login(text)
        if not gdz_user:
            bot.send_message(
                message.chat.id,
                "Пользователь с таким логином в GDZgo не найден. Проверьте логин и попробуйте ещё раз:",
            )
            return
        if gdz_user["ban_flag"]:
            with state_lock:
                user_states.pop(uid, None)
            bot.send_message(message.chat.id, "⛔ Этот аккаунт заблокирован в GDZgo.")
            return
        with state_lock:
            user_states.pop(uid, None)
        upsert_bot_user(
            message.from_user,
            linked_uid=int(gdz_user["rec_uid"]),
            linked_login=str(gdz_user["entry_tag"]),
        )
        send_shop_categories(message.chat.id, gdz_user)
        return

    if st and st.get("step") == "WAIT_COINS_STARS":
        try:
            s_amt = int(text)
        except ValueError:
            bot.send_message(message.chat.id, "Введите целое число звёзд ⭐, например: 25")
            return
        if s_amt <= 0 or s_amt > 100000:
            bot.send_message(message.chat.id, "Укажите сумму от 1 до 100000 ⭐:")
            return
        with state_lock:
            user_states.pop(uid, None)
        gdz_user = get_linked_gdz_user(uid)
        if not gdz_user:
            bot.send_message(message.chat.id, "Сначала привяжите аккаунт GDZgo через /start")
            return
        if get_feature_flags()["pay_stars_disabled_tg"]:
            bot.send_message(message.chat.id, "⛔ Оплата через Telegram Stars в Telegram отключена администратором.")
            return
        pricing = get_runtime_pricing()
        coins = max(1, int(s_amt * pricing["coins_per_star"] + 0.5))
        order = create_order_for_tg_buyer(
            gdz_user,
            uid,
            "COINS",
            coins_amount=coins,
            stars_amount=s_amt,
        )
        send_stars_invoice_for_order(message.chat.id, order)
        return

    if st and st.get("step") == "WAIT_COINS_GRAM":
        try:
            c_amt = int(text)
        except ValueError:
            bot.send_message(message.chat.id, "Введите целое число монет 🪙, например: 150")
            return
        if c_amt < 10 or c_amt > 50000:
            bot.send_message(message.chat.id, "Укажите количество от 10 до 50000 монет:")
            return
        with state_lock:
            user_states.pop(uid, None)
        gdz_user = get_linked_gdz_user(uid)
        if not gdz_user:
            bot.send_message(message.chat.id, "Сначала привяжите аккаунт GDZgo через /start")
            return
        ord_g, err = create_gram_order_for_tg_buyer(gdz_user, "COINS", coins_amount=c_amt)
        if err or not ord_g:
            bot.send_message(message.chat.id, f"❌ {err or 'Ошибка создания заказа'}")
        else:
            send_gram_invoice_for_order(message.chat.id, ord_g)
        return

    # Если человек просто ввёл 6-символьный pay_code текстом
    clean_code = text.upper()
    if len(clean_code) == 6 and clean_code.isalnum():
        flags_c = get_feature_flags()
        if flags_c["pay_stars_disabled_apk"] and flags_c["pay_stars_disabled_tg"]:
            bot.send_message(message.chat.id, "⛔ Оплата через Telegram Stars отключена администратором.")
            return
        with db_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT o.order_uid, o.pay_code, o.buyer_uid, o.buyer_login,
                           o.item_kind, o.plan_days, o.coins_amount, o.target_bg_id,
                           o.stars_amount, o.status_tag,
                           COALESCE(b.title_txt, '') AS bg_title
                    FROM banka_stars_orders o
                    LEFT JOIN banka_shop_backgrounds b ON b.bg_uid = o.target_bg_id
                    WHERE UPPER(o.pay_code) = %s AND o.status_tag = 'PENDING'
                    LIMIT 1;
                    """,
                    (clean_code,),
                )
                order = cur.fetchone()
        if order:
            upsert_bot_user(
                message.from_user,
                linked_uid=int(order["buyer_uid"]),
                linked_login=str(order.get("buyer_login") or ""),
            )
            send_stars_invoice_for_order(message.chat.id, order)
            return

    linked = get_linked_gdz_user(uid)
    bot.send_message(
        message.chat.id,
        "Используйте кнопки меню или перейдите по кнопке оплаты в приложении GDZgo.",
        reply_markup=main_menu_markup(str(linked["entry_tag"]) if linked else ""),
    )


@bot.pre_checkout_query_handler(func=lambda q: True)
def handle_pre_checkout(query: types.PreCheckoutQuery) -> None:
    upsert_bot_user(query.from_user)
    payload = (query.invoice_payload or "").strip()
    if not payload.startswith("gdz_order:") or query.currency != "XTR":
        bot.answer_pre_checkout_query(query.id, ok=False, error_message="Некорректный счёт.")
        return
    try:
        _, oid_str, code = payload.split(":", 2)
        order_uid = int(oid_str)
    except Exception:
        bot.answer_pre_checkout_query(query.id, ok=False, error_message="Некорректный код заказа.")
        return

    try:
        with db_connect() as conn:
            with conn.cursor() as cur:
                flags_p = get_feature_flags(cur)
                if flags_p["pay_stars_disabled_apk"] and flags_p["pay_stars_disabled_tg"]:
                    bot.answer_pre_checkout_query(query.id, ok=False, error_message="Оплата через Telegram Stars отключена администратором.")
                    return
                cur.execute(
                    """
                    SELECT order_uid, pay_code, stars_amount, status_tag
                    FROM banka_stars_orders
                    WHERE order_uid = %s;
                    """,
                    (order_uid,),
                )
                order = cur.fetchone()
        if not order or str(order["pay_code"]).upper() != code.upper():
            bot.answer_pre_checkout_query(query.id, ok=False, error_message="Заказ не найден.")
            return
        if order["status_tag"] != "PENDING":
            delete_uncleaned_invoices_for_order(order_uid)
            bot.answer_pre_checkout_query(
                query.id,
                ok=False,
                error_message="Оплата отменена или заказ уже закрыт. Деньги не списаны.",
            )
            return
        if int(order["stars_amount"]) != int(query.total_amount):
            bot.answer_pre_checkout_query(
                query.id,
                ok=False,
                error_message="Сумма заказа изменилась. Создайте новый счёт.",
            )
            return
        bot.answer_pre_checkout_query(query.id, ok=True)
    except Exception:
        bot.answer_pre_checkout_query(
            query.id,
            ok=False,
            error_message="Временная ошибка базы данных, повторите попытку.",
        )


@bot.message_handler(content_types=["successful_payment"])
def handle_successful_payment(message: types.Message) -> None:
    upsert_bot_user(message.from_user)
    sp = message.successful_payment
    if not sp or not message.from_user:
        return
    tg_uid = message.from_user.id
    charge_id = sp.telegram_payment_charge_id
    payload = (sp.invoice_payload or "").strip()

    try:
        _, oid_str, _ = payload.split(":", 2)
        order_uid = int(oid_str)
    except Exception:
        return

    need_refund = False
    summary_text = ""

    with db_connect() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT order_uid, pay_code, buyer_uid, buyer_login,
                           item_kind, plan_days, coins_amount, target_bg_id,
                           stars_amount, status_tag, telegram_charge_id
                    FROM banka_stars_orders
                    WHERE order_uid = %s
                    FOR UPDATE;
                    """,
                    (order_uid,),
                )
                order = cur.fetchone()
                if not order:
                    need_refund = True
                elif order.get("telegram_charge_id") == charge_id:
                    return
                elif order["status_tag"] != "PENDING":
                    need_refund = True
                else:
                    paid_ms = now_ms()
                    cur.execute(
                        """
                        UPDATE banka_stars_orders
                        SET status_tag = 'PAID',
                            telegram_user_id = %s,
                            telegram_charge_id = %s,
                            paid_ms = %s
                        WHERE order_uid = %s;
                        """,
                        (tg_uid, charge_id, paid_ms, order_uid),
                    )
                    buyer_uid = int(order["buyer_uid"])
                    stars_amt = int(order["stars_amount"])
                    kind = str(order["item_kind"]).upper()

                    if kind == "COINS":
                        coins = max(1, int(order["coins_amount"]))
                        cur.execute(
                            "UPDATE banka_profiles_vault SET vault_tokens = vault_tokens + %s WHERE rec_uid = %s;",
                            (coins, buyer_uid),
                        )
                        insert_user_notice(
                            cur,
                            buyer_uid,
                            "COIN_PURCHASE_REWARD",
                            f"+{coins} монет за ⭐ {stars_amt}!",
                            f"Оплата через Telegram Stars выполнена. Начислено {coins} монет.",
                        )
                        summary_text = f"🪙 Начислено <b>+{coins} монет</b>!"
                    elif kind == "BACKGROUND":
                        bg_uid = int(order["target_bg_id"])
                        cur.execute(
                            "SELECT title_txt FROM banka_shop_backgrounds WHERE bg_uid = %s FOR UPDATE;",
                            (bg_uid,),
                        )
                        bg_row = cur.fetchone()
                        bg_title = bg_row["title_txt"] if bg_row else f"Фон #{bg_uid}"
                        cur.execute(
                            """
                            INSERT INTO banka_user_backgrounds (owner_uid, bg_uid, granted_via)
                            VALUES (%s, %s, 'STARS')
                            ON CONFLICT (owner_uid, bg_uid) DO NOTHING
                            RETURNING bg_uid;
                            """,
                            (buyer_uid, bg_uid),
                        )
                        if cur.fetchone():
                            cur.execute(
                                """
                                UPDATE banka_shop_backgrounds
                                SET sold_count = COALESCE(sold_count, 0) + 1,
                                    earned_stars = COALESCE(earned_stars, 0) + %s
                                WHERE bg_uid = %s;
                                """,
                                (stars_amt, bg_uid),
                            )
                        insert_user_notice(
                            cur,
                            buyer_uid,
                            "COIN_PURCHASE_REWARD",
                            f"Фон «{bg_title}» куплен за ⭐ {stars_amt}!",
                            f"Вы приобрели фон «{bg_title}» через Telegram Stars. Он уже доступен в коллекции.",
                        )
                        summary_text = f"🎨 Фон «<b>{html.escape(str(bg_title))}</b>» добавлен в вашу коллекцию!"
                    else:
                        days = max(1, int(order["plan_days"] or 30))
                        grant_timed_premium_in_tx(cur, buyer_uid, days, stars_amt)
                        summary_text = f"👑 Статус <b>Premium на {days} дн.</b> активирован!"

    if need_refund:
        try:
            bot.refund_star_payment(tg_uid, charge_id)
        except Exception:
            pass
        bot.send_message(
            message.chat.id,
            "⚠️ Этот заказ уже был отменён ранее. Звёзды возвращены на ваш баланс Telegram.",
        )
        return

    upsert_bot_user(
        message.from_user,
        linked_uid=int(order["buyer_uid"]),
        linked_login=str(order.get("buyer_login") or ""),
    )
    delete_uncleaned_invoices_for_order(order_uid)
    bot.send_message(
        message.chat.id,
        f"✅ <b>Оплата прошла успешно!</b>\n{summary_text}\n"
        f"Аккаунт GDZgo: <code>@{html.escape(str(order.get('buyer_login') or ''))}</code>",
        parse_mode="HTML",
        reply_markup=main_menu_markup(str(order.get("buyer_login") or "")),
    )


def cancelled_invoice_watcher() -> None:
    while True:
        try:
            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT i.order_uid, i.chat_id, i.message_id, o.status_tag
                        FROM banka_stars_invoices i
                        JOIN banka_stars_orders o ON o.order_uid = i.order_uid
                        WHERE COALESCE(i.cleaned_flag, FALSE) = FALSE AND o.status_tag <> 'PENDING'
                        LIMIT 30;
                        """
                    )
                    rows = cur.fetchall()
                    for r in rows:
                        try:
                            bot.delete_message(int(r["chat_id"]), int(r["message_id"]))
                        except Exception:
                            pass
                        cur.execute(
                            """
                            UPDATE banka_stars_invoices
                            SET cleaned_flag = TRUE
                            WHERE order_uid = %s AND chat_id = %s AND message_id = %s;
                            """,
                            (r["order_uid"], r["chat_id"], r["message_id"]),
                        )
        except Exception:
            pass
        time.sleep(2.0)


def login_alerts_worker() -> None:
    while True:
        try:
            pending_prompts: list[dict[str, Any]] = []
            pending: list[dict[str, Any]] = []
            ts_now = now_ms()
            with db_connect() as conn:
                with conn.transaction():
                    with conn.cursor() as cur:
                        cur.execute(
                            """
                            SELECT req_uid, token, code1, code2, mode, device_model, source_app,
                                   tg_user_id, gdz_user_id, gdz_login
                            FROM banka_tg_auth_requests
                            WHERE status_tag = 'PENDING'
                              AND mode IN ('LOGIN_PINNED', 'BIND')
                              AND COALESCE(push_sent, FALSE) = FALSE
                              AND COALESCE(tg_user_id, 0) > 0
                              AND (%s - created_ms) <= 600000
                            ORDER BY req_uid ASC
                            LIMIT 10
                            FOR UPDATE SKIP LOCKED;
                            """,
                            (ts_now,),
                        )
                        pending_prompts = cur.fetchall()
                        if pending_prompts:
                            req_ids = [int(r["req_uid"]) for r in pending_prompts]
                            cur.execute(
                                "UPDATE banka_tg_auth_requests SET push_sent = TRUE WHERE req_uid = ANY(%s);",
                                (req_ids,),
                            )

                        cur.execute(
                            """
                            SELECT alert_uid, user_uid, tg_user_id, user_login,
                                   event_kind, device_model, source_app, event_time_msk
                            FROM banka_tg_login_alerts
                            WHERE status_tag = 'PENDING'
                            ORDER BY alert_uid ASC
                            LIMIT 15
                            FOR UPDATE SKIP LOCKED;
                            """
                        )
                        pending = cur.fetchall()
                        if pending:
                            ids = [int(r["alert_uid"]) for r in pending]
                            cur.execute(
                                "UPDATE banka_tg_login_alerts SET status_tag = 'SENDING' WHERE alert_uid = ANY(%s);",
                                (ids,),
                            )
            for req in pending_prompts:
                try:
                    send_tg_auth_prompt(int(req["tg_user_id"]), req)
                except Exception as push_err:
                    print(f"login_alerts_worker auth prompt failed: {push_err}")
            for al in pending:
                aid = int(al["alert_uid"])
                tg_id = int(al["tg_user_id"])
                u_login = html.escape(str(al.get("user_login") or ""))
                ev = str(al.get("event_kind") or "ВХОД").upper()
                dev = html.escape(str(al.get("device_model") or "Устройство"))
                src = html.escape(str(al.get("source_app") or "GDZgo"))
                t_msk = html.escape(str(al.get("event_time_msk") or now_msk_alert_str()))
                title = (
                    "🆕 <b>Регистрация в GDZgo</b>"
                    if ("РЕГ" in ev or "REG" in ev)
                    else "🔐 <b>Вход в аккаунт GDZgo</b>"
                )
                txt = (
                    f"{title}\n\n"
                    f"👤 Ник: <b>@{u_login}</b>\n"
                    f"🕒 Время: <b>{t_msk}</b>\n"
                    f"📱 Устройство: <b>{dev}</b> ({src})"
                )
                ok = False
                try:
                    bot.send_message(tg_id, txt, parse_mode="HTML")
                    ok = True
                except Exception as send_err:
                    print(f"login_alerts_worker send failed (tg={tg_id}): {send_err}")
                try:
                    with db_connect() as conn:
                        with conn.cursor() as cur:
                            cur.execute(
                                "UPDATE banka_tg_login_alerts SET status_tag = %s, sent_stamp = CURRENT_TIMESTAMP WHERE alert_uid = %s;",
                                ("SENT" if ok else "FAILED", aid),
                            )
                except Exception:
                    pass
        except Exception as err:
            print(f"login_alerts_worker error: {err}")
        time.sleep(2.0)


def _staff_can_receive_support_alerts(row: dict[str, Any]) -> bool:
    role = str(row.get("rank_badge") or "STUDENT").upper()
    if role == "ADMIN":
        return True
    if role != "MODERATOR":
        return False
    raw = str(row.get("perms_json") or "").strip()
    if not raw:
        return False
    try:
        perms = json.loads(raw)
        if not isinstance(perms, dict):
            return False
        return bool(perms.get("answerSupportTickets")) or bool(perms.get("viewTechSupport"))
    except Exception:
        return False


def realtime_notifications_worker() -> None:
    while True:
        try:
            support_deliveries: list[tuple[int, int]] = []
            author_status_deliveries: list[tuple[int, int, str]] = []
            chat_deliveries: list[tuple[int, str]] = []
            with db_connect() as conn:
                with conn.transaction():
                    with conn.cursor() as cur:
                        cur.execute(
                            """
                            SELECT state_key, last_id, COALESCE(payload_json, '') AS payload_json
                            FROM banka_bot_notify_state
                            WHERE state_key IN ('support_last_id', 'chat_last_id', 'author_ticket_statuses')
                            FOR UPDATE;
                            """
                        )
                        state_rows = {str(r["state_key"]): r for r in cur.fetchall()}

                        if "support_last_id" not in state_rows:
                            cur.execute("SELECT COALESCE(MAX(ticket_uid), 0) AS mx FROM banka_support_tickets;")
                            init_sup = int((cur.fetchone() or {}).get("mx") or 0)
                            cur.execute(
                                """
                                INSERT INTO banka_bot_notify_state (state_key, last_id, payload_json)
                                VALUES ('support_last_id', %s, '')
                                ON CONFLICT (state_key) DO NOTHING;
                                """,
                                (init_sup,),
                            )
                            last_sup = init_sup
                        else:
                            last_sup = int(state_rows["support_last_id"]["last_id"] or 0)

                        if "chat_last_id" not in state_rows:
                            cur.execute("SELECT COALESCE(MAX(msg_uid), 0) AS mx FROM banka_chat_messages;")
                            init_chat = int((cur.fetchone() or {}).get("mx") or 0)
                            cur.execute(
                                """
                                INSERT INTO banka_bot_notify_state (state_key, last_id, payload_json)
                                VALUES ('chat_last_id', %s, '')
                                ON CONFLICT (state_key) DO NOTHING;
                                """,
                                (init_chat,),
                            )
                            last_chat = init_chat
                        else:
                            last_chat = int(state_rows["chat_last_id"]["last_id"] or 0)

                        cur.execute(
                            """
                            SELECT t.ticket_uid, t.author_uid, UPPER(COALESCE(t.status_tag, 'PENDING')) AS status_tag,
                                   COALESCE(
                                       NULLIF(u.tg_user_id, 0),
                                       COALESCE((
                                           SELECT MAX(NULLIF(bu.tg_user_id, 0))
                                           FROM banka_bot_users bu
                                           WHERE COALESCE(NULLIF(bu.linked_gdz_uid, 0), NULLIF(bu.gdz_user_id, 0), 0) = t.author_uid
                                       ), 0)
                                   ) AS tg_user_id,
                                   COALESCE(u.notify_support_tg, TRUE) AS notify_support_tg,
                                   COALESCE(u.ban_flag, FALSE) AS ban_flag
                            FROM banka_support_tickets t
                            LEFT JOIN banka_profiles_vault u ON u.rec_uid = t.author_uid
                            ORDER BY t.ticket_uid DESC
                            LIMIT 300;
                            """
                        )
                        all_recent_tickets = cur.fetchall()
                        cur_status_map = {str(int(r["ticket_uid"])): str(r["status_tag"]) for r in all_recent_tickets}
                        if "author_ticket_statuses" not in state_rows:
                            cur.execute(
                                """
                                INSERT INTO banka_bot_notify_state (state_key, last_id, payload_json)
                                VALUES ('author_ticket_statuses', 0, %s)
                                ON CONFLICT (state_key) DO NOTHING;
                                """,
                                (json.dumps(cur_status_map),),
                            )
                        else:
                            raw_prev = str(state_rows["author_ticket_statuses"].get("payload_json") or "{}")
                            try:
                                prev_map = json.loads(raw_prev)
                                if not isinstance(prev_map, dict):
                                    prev_map = {}
                            except Exception:
                                prev_map = {}
                            for tr in all_recent_tickets:
                                tid_s = str(int(tr["ticket_uid"]))
                                st_now = str(tr["status_tag"])
                                st_prev = str(prev_map.get(tid_s) or "")
                                if st_now in ("IN_REVIEW", "APPROVED", "REJECTED", "TECH_SECTION") and st_prev != st_now:
                                    tg_author = int(tr.get("tg_user_id") or 0)
                                    if tg_author > 0 and not bool(tr.get("ban_flag")) and bool(tr.get("notify_support_tg")):
                                        author_status_deliveries.append((tg_author, int(tr["ticket_uid"]), st_now))
                            if cur_status_map != prev_map:
                                cur.execute(
                                    "UPDATE banka_bot_notify_state SET payload_json = %s WHERE state_key = 'author_ticket_statuses';",
                                    (json.dumps(cur_status_map),),
                                )

                        cur.execute(
                            """
                            SELECT ticket_uid, author_uid
                            FROM banka_support_tickets
                            WHERE ticket_uid > %s
                            ORDER BY ticket_uid ASC
                            LIMIT 25;
                            """,
                            (last_sup,),
                        )
                        new_tickets = cur.fetchall()
                        if new_tickets:
                            max_sup = max(int(t["ticket_uid"]) for t in new_tickets)
                            cur.execute(
                                "SELECT COUNT(*) AS unrev FROM banka_support_tickets WHERE status_tag IN ('PENDING', 'IN_REVIEW');"
                            )
                            unrev_cnt = int((cur.fetchone() or {}).get("unrev") or 0)
                            cur.execute(
                                """
                                SELECT rec_uid, rank_badge, perms_json, effective_tg_user_id AS tg_user_id
                                FROM (
                                    SELECT rec_uid, rank_badge, perms_json,
                                           COALESCE(
                                               NULLIF(tg_user_id, 0),
                                               COALESCE((
                                                   SELECT MAX(NULLIF(bu.tg_user_id, 0))
                                                   FROM banka_bot_users bu
                                                   WHERE COALESCE(NULLIF(bu.linked_gdz_uid, 0), NULLIF(bu.gdz_user_id, 0), 0) = rec_uid
                                               ), 0)
                                           ) AS effective_tg_user_id
                                    FROM banka_profiles_vault
                                    WHERE COALESCE(ban_flag, FALSE) = FALSE
                                      AND COALESCE(notify_support_tg, TRUE) = TRUE
                                      AND rank_badge IN ('ADMIN', 'MODERATOR')
                                ) st_sub
                                WHERE effective_tg_user_id > 0;
                                """
                            )
                            staff_rows = cur.fetchall()
                            for st in staff_rows:
                                if not _staff_can_receive_support_alerts(st):
                                    continue
                                st_uid = int(st["rec_uid"])
                                st_tg = int(st["tg_user_id"])
                                st_role = str(st.get("rank_badge") or "").upper()
                                has_visible = any(
                                    st_role == "ADMIN" or int(t.get("author_uid") or 0) != st_uid
                                    for t in new_tickets
                                )
                                if has_visible and st_tg > 0:
                                    support_deliveries.append((st_tg, max(1, unrev_cnt)))
                            cur.execute(
                                "UPDATE banka_bot_notify_state SET last_id = %s WHERE state_key = 'support_last_id';",
                                (max_sup,),
                            )

                        cur.execute(
                            """
                            SELECT
                                s.tg_user_id,
                                s.room_uid,
                                s.room_kind,
                                MAX(s.msg_uid) AS max_msg_uid,
                                MAX(s.chat_title) AS chat_title
                            FROM (
                                SELECT
                                    COALESCE(
                                        NULLIF(u.tg_user_id, 0),
                                        COALESCE((
                                            SELECT MAX(NULLIF(bu.tg_user_id, 0))
                                            FROM banka_bot_users bu
                                            WHERE COALESCE(NULLIF(bu.linked_gdz_uid, 0), NULLIF(bu.gdz_user_id, 0), 0) = u.rec_uid
                                        ), 0)
                                    ) AS tg_user_id,
                                    m.room_uid,
                                    UPPER(COALESCE(r.kind_tag, 'DIRECT')) AS room_kind,
                                    m.msg_uid,
                                    CASE
                                        WHEN UPPER(COALESCE(r.kind_tag, 'DIRECT')) IN ('DIRECT', 'DM')
                                            THEN COALESCE(NULLIF(TRIM(COALESCE(su.title_first, '') || ' ' || COALESCE(su.title_last, '')), ''), su.entry_tag, 'Личный чат')
                                        ELSE COALESCE(NULLIF(r.title_txt, ''), 'Групповой чат')
                                    END AS chat_title
                                FROM banka_chat_messages m
                                INNER JOIN banka_chat_rooms r ON r.room_uid = m.room_uid
                                INNER JOIN banka_chat_members cm
                                    ON cm.room_uid = m.room_uid
                                   AND cm.member_uid <> m.sender_uid
                                   AND COALESCE(cm.is_ghost_member, FALSE) = FALSE
                                   AND COALESCE(cm.is_banned_in_group, FALSE) = FALSE
                                INNER JOIN banka_profiles_vault u
                                    ON u.rec_uid = cm.member_uid
                                   AND COALESCE(u.ban_flag, FALSE) = FALSE
                                   AND COALESCE(u.notify_chats_tg, TRUE) = TRUE
                                LEFT JOIN banka_profiles_vault su ON su.rec_uid = m.sender_uid
                                WHERE m.msg_uid > %s
                                  AND COALESCE(m.is_deleted, FALSE) = FALSE
                                  AND NOT EXISTS (
                                      SELECT 1 FROM banka_user_blocks b
                                      WHERE b.blocker_uid = u.rec_uid AND b.blocked_uid = m.sender_uid
                                  )
                            ) s
                            WHERE s.tg_user_id > 0
                            GROUP BY s.tg_user_id, s.room_uid, s.room_kind
                            ORDER BY MAX(s.msg_uid) ASC
                            LIMIT 60;
                            """,
                            (last_chat,),
                        )
                        new_chat_rows = cur.fetchall()
                        cur.execute(
                            "SELECT COALESCE(MAX(msg_uid), %s) AS mx FROM banka_chat_messages WHERE msg_uid > %s;",
                            (last_chat, last_chat),
                        )
                        max_chat = int((cur.fetchone() or {}).get("mx") or last_chat)
                        if max_chat > last_chat:
                            cur.execute(
                                "UPDATE banka_bot_notify_state SET last_id = %s WHERE state_key = 'chat_last_id';",
                                (max_chat,),
                            )
                        for cr in new_chat_rows:
                            tg_rec = int(cr.get("tg_user_id") or 0)
                            title = str(cr.get("chat_title") or "Чат").strip() or "Чат"
                            r_kind = str(cr.get("room_kind") or "DIRECT").upper()
                            if tg_rec > 0:
                                chat_deliveries.append((tg_rec, title, r_kind))

            for tg_rec, unrev_cnt in support_deliveries:
                try:
                    kb_s = types.InlineKeyboardMarkup(row_width=1)
                    kb_s.add(
                        types.InlineKeyboardButton(
                            text="🔕 Откл. уведомления жалоб",
                            callback_data="notif:mute_support",
                        )
                    )
                    bot.send_message(tg_rec, f"новая жалоба | {unrev_cnt}", reply_markup=kb_s)
                except Exception as send_err:
                    print(f"realtime support notify failed (tg={tg_rec}): {send_err}")

            verdict_labels = {
                "APPROVED": "Одобрено",
                "REJECTED": "Отказано",
                "TECH_SECTION": "Передано в тех. раздел",
            }
            for tg_author, tid_val, st_now in author_status_deliveries:
                try:
                    kb_a = types.InlineKeyboardMarkup(row_width=1)
                    kb_a.add(
                        types.InlineKeyboardButton(
                            text="🔕 Откл. уведомления жалоб",
                            callback_data="notif:mute_support",
                        )
                    )
                    if st_now == "IN_REVIEW":
                        msg_a = f"🔵 Вашу жалобу #{tid_val} взяли на рассмотрение"
                    else:
                        msg_a = f"⚖️ По вашей жалобе #{tid_val} вынесен вердикт: {verdict_labels.get(st_now, st_now)}"
                    bot.send_message(tg_author, msg_a, reply_markup=kb_a)
                except Exception as send_err:
                    print(f"realtime author status notify failed (tg={tg_author}): {send_err}")

            for tg_rec, chat_title, r_kind in chat_deliveries:
                try:
                    kb_c = types.InlineKeyboardMarkup(row_width=1)
                    kb_c.add(
                        types.InlineKeyboardButton(
                            text="🔕 Откл. уведомления чатов",
                            callback_data="notif:mute_chats",
                        )
                    )
                    if r_kind in ("DIRECT", "DM"):
                        msg_c = f"💬 Новое сообщение в ЛС от {chat_title}"
                    else:
                        msg_c = f"💬 Новое сообщение в чате: {chat_title}"
                    bot.send_message(tg_rec, msg_c, reply_markup=kb_c)
                except Exception as send_err:
                    print(f"realtime chat notify failed (tg={tg_rec}): {send_err}")
        except Exception as err:
            print(f"realtime_notifications_worker error: {err}")
        time.sleep(2.5)


# -----------------------------
# Веб-портал & Админ-панель (/, /admin, /api/*)
# -----------------------------
def serialize_admin(row: dict[str, Any]) -> dict[str, Any]:
    role = str(row.get("role") or ROLE_USER)
    perms = {k: True for k in ALL_PERMISSIONS} if role == ROLE_SUPER_ADMIN else safe_json_dict(row.get("perms_json"))
    return {
        "web_uid": int(row["web_uid"]),
        "login": str(row["login"]),
        "display_name": str(row.get("display_name") or row["login"]),
        "role": role,
        "permissions": perms,
        "created_ms": int(row.get("created_ms") or 0),
        "last_login_ms": int(row.get("last_login_ms") or 0),
    }


def has_perm(user: dict[str, Any] | None, perm: str | None = None) -> bool:
    if not user:
        return False
    role = user["role"]
    if role == ROLE_SUPER_ADMIN:
        return True
    if role != ROLE_MODERATOR:
        return False
    if perm is None:
        return True
    return bool(user["permissions"].get(perm))


HTML_PAGE = r"""<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>GDZgo Bot — Портал и Админ-панель</title>
<style>
  :root {
    --bg: #070b14;
    --panel: rgba(17, 25, 42, 0.88);
    --border: rgba(148, 163, 184, 0.18);
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --accent2: #818cf8;
    --ok: #34d399;
    --warn: #fbbf24;
    --err: #fb7185;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: radial-gradient(circle at 15% 10%, #102142 0%, var(--bg) 55%);
    color: var(--text);
    min-height: 100vh;
  }
  .wrap { max-width: 1180px; margin: 0 auto; padding: 20px 16px 48px; }
  .topbar {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 12px; padding: 14px 18px; border-radius: 18px;
    background: var(--panel); border: 1px solid var(--border); backdrop-filter: blur(12px);
    margin-bottom: 18px;
  }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 18px; }
  .pill {
    font-size: 12px; padding: 4px 10px; border-radius: 999px;
    background: rgba(56,189,248,0.16); color: var(--accent); border: 1px solid rgba(56,189,248,0.35);
  }
  .pill.super { background: rgba(251,191,36,0.18); color: var(--warn); border-color: rgba(251,191,36,0.4); }
  .pill.mod { background: rgba(129,140,248,0.2); color: #c7d2fe; border-color: rgba(129,140,248,0.4); }
  .pill.user { background: rgba(251,113,133,0.16); color: var(--err); border-color: rgba(251,113,133,0.35); }
  .card {
    background: var(--panel); border: 1px solid var(--border); border-radius: 18px;
    padding: 18px; margin-bottom: 16px; backdrop-filter: blur(10px);
  }
  .auth-box { max-width: 430px; margin: 40px auto; }
  .tabs { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px; }
  .tab {
    padding: 9px 14px; border-radius: 12px; border: 1px solid var(--border);
    background: rgba(15,23,42,0.7); color: var(--muted); cursor: pointer; font-weight: 600; font-size: 14px;
  }
  .tab.active {
    background: linear-gradient(135deg, rgba(56,189,248,0.24), rgba(129,140,248,0.24));
    color: #fff; border-color: rgba(56,189,248,0.5);
  }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; }
  .kpi {
    padding: 15px; border-radius: 15px; background: rgba(15, 23, 42, 0.72);
    border: 1px solid var(--border);
  }
  .kpi .lbl { color: var(--muted); font-size: 12px; margin-bottom: 6px; }
  .kpi .val { font-size: 24px; font-weight: 800; color: #fff; }
  .kpi .sub { color: var(--ok); font-size: 12px; margin-top: 4px; }
  input, textarea, select {
    width: 100%; padding: 10px 12px; border-radius: 11px;
    border: 1px solid var(--border); background: rgba(8, 13, 25, 0.9);
    color: var(--text); font-size: 14px; margin-top: 6px; margin-bottom: 12px;
  }
  textarea { min-height: 96px; resize: vertical; font-family: inherit; }
  label { font-size: 13px; color: var(--muted); display: block; }
  button {
    padding: 10px 16px; border-radius: 11px; border: 0; cursor: pointer;
    font-weight: 600; font-size: 14px; color: #04101d;
    background: linear-gradient(135deg, var(--accent), var(--accent2));
  }
  button.sec {
    background: rgba(148,163,184,0.16); color: var(--text);
    border: 1px solid var(--border);
  }
  button.danger { background: rgba(251,113,133,0.2); color: #fecdd3; border: 1px solid rgba(251,113,133,0.45); }
  button:disabled { opacity: 0.55; cursor: not-allowed; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid rgba(148,163,184,0.12); vertical-align: top; }
  th { color: var(--muted); font-weight: 600; }
  .table-wrap { overflow-x: auto; }
  .msg { padding: 10px 12px; border-radius: 12px; margin-bottom: 12px; font-size: 13px; }
  .msg.ok { background: rgba(52,211,153,0.15); border: 1px solid rgba(52,211,153,0.4); color: #a7f3d0; }
  .msg.err { background: rgba(251,113,133,0.15); border: 1px solid rgba(251,113,133,0.4); color: #fecdd3; }
  .muted { color: var(--muted); font-size: 13px; }
  .row-actions { display: flex; flex-wrap: wrap; gap: 6px; }
  .perm-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 6px; margin-top: 8px; }
  .perm-item {
    display: flex; align-items: center; gap: 8px; padding: 6px 10px;
    border-radius: 10px; background: rgba(15,23,42,0.7); border: 1px solid var(--border);
    font-size: 12px; cursor: pointer;
  }
  .perm-item input { width: auto; margin: 0; }
  .modal-bg {
    position: fixed; inset: 0; background: rgba(3,7,18,0.75);
    display: none; align-items: center; justify-content: center; padding: 16px; z-index: 50;
  }
  .modal-bg.open { display: flex; }
  .modal {
    width: 100%; max-width: 780px; max-height: 88vh; overflow-y: auto;
    background: #0d1526; border: 1px solid var(--border); border-radius: 18px; padding: 20px;
  }
  .hide { display: none !important; }
</style>
</head>
<body>
<div class="wrap">
  <div class="topbar">
    <div class="brand">
      <span>⭐ GDZgo Bot</span>
      <span id="routeBadge" class="pill">Портал</span>
    </div>
    <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
      <a id="switchAdminLink" href="/admin" class="pill" style="text-decoration:none;">Перейти в /admin</a>
      <span id="userBadge" class="pill hide"></span>
      <button id="logoutBtn" class="sec hide" onclick="doLogout()">Выйти</button>
    </div>
  </div>

  <!-- AUTH VIEW -->
  <div id="authCard" class="card auth-box hide">
    <h2 id="authTitle" style="margin-top:0;">Вход</h2>
    <p id="bootstrapHint" class="msg ok hide"></p>
    <div class="tabs">
      <button id="tabLogin" class="tab active" onclick="setAuthMode('login')">Вход</button>
      <button id="tabReg" class="tab" onclick="setAuthMode('register')">Регистрация</button>
    </div>
    <div id="authMsg"></div>
    <label>Логин</label>
    <input id="authLogin" placeholder="например: admin" autocomplete="username" />
    <div id="regNameWrap" class="hide">
      <label>Имя (для отображения)</label>
      <input id="authName" placeholder="Ваше имя" />
    </div>
    <label>Пароль</label>
    <input id="authPass" type="password" placeholder="Минимум 6 символов" autocomplete="current-password" />
    <button id="authSubmitBtn" style="width:100%;" onclick="submitAuth()">Войти</button>
  </div>

  <!-- NOT ADMIN / NOT MODERATOR -->
  <div id="deniedCard" class="card auth-box hide" style="text-align:center;">
    <h2 style="color:var(--err);margin-top:0;">Доступ ограничен</h2>
    <p style="font-size:16px;font-weight:600;">Вы не админ и не модератор</p>
    <p class="muted">Ваш аккаунт зарегистрирован в системе. Попросите Супер-Администратора выдать вам роль модератора и права доступа.</p>
    <button class="sec" onclick="doLogout()">Выйти из аккаунта</button>
  </div>

  <!-- ADMIN / MODERATOR PANEL -->
  <div id="panelView" class="hide">
    <div id="navTabs" class="tabs"></div>
    <div id="panelAlert"></div>

    <div id="secStats" class="hide"></div>
    <div id="secUsers" class="hide"></div>
    <div id="secOrders" class="hide"></div>
    <div id="secMessages" class="hide"></div>
    <div id="secAdmins" class="hide"></div>
  </div>
</div>

<!-- USER DETAIL MODAL -->
<div id="userModalBg" class="modal-bg" onclick="if(event.target===this) closeModal()">
  <div class="modal">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
      <h3 id="modalTitle" style="margin:0;">Профиль пользователя бота</h3>
      <button class="sec" onclick="closeModal()">Закрыть</button>
    </div>
    <div id="modalBody"></div>
  </div>
</div>

<script>
const PERM_LABELS = {
  view_stats: "Доходы и аналитика",
  view_users: "Пользователи и история ⭐",
  view_orders: "Все заказы Stars",
  send_dm: "Личные сообщения (ЛС)",
  send_broadcast: "Массовая рассылка",
  manage_orders: "Отмена PENDING-заказов"
};

let authToken = sessionStorage.getItem("gdz_bot_token") || "";
let currentUser = null;
let authMode = "login";
let activeTab = "";
let cachedUsers = [];
const isAdminPath = window.location.pathname.startsWith("/admin");

document.getElementById("routeBadge").textContent = isAdminPath ? "Админ-панель (/admin)" : "Портал пользователей (/)";
if (isAdminPath) {
  document.getElementById("switchAdminLink").href = "/";
  document.getElementById("switchAdminLink").textContent = "На главную (/)";
}

function el(tag, text, cls) {
  const n = document.createElement(tag);
  if (text !== undefined && text !== null) n.textContent = String(text);
  if (cls) n.className = cls;
  return n;
}

function showMsg(containerId, text, isErr) {
  const box = document.getElementById(containerId);
  box.innerHTML = "";
  if (!text) return;
  box.appendChild(el("div", text, "msg " + (isErr ? "err" : "ok")));
}

function fmtTime(ms) {
  if (!ms) return "—";
  const d = new Date(Number(ms) + 3 * 3600 * 1000);
  const pad = n => String(n).padStart(2, "0");
  return `${pad(d.getUTCDate())}.${pad(d.getUTCMonth()+1)}.${d.getUTCFullYear()} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} МСК`;
}

async function api(path, opts = {}) {
  const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
  if (authToken) headers["Authorization"] = "Bearer " + authToken;
  const res = await fetch(path, Object.assign({}, opts, { headers }));
  let data = {};
  try { data = await res.json(); } catch (_) {}
  if (!res.ok) throw new Error(data.error || ("Ошибка HTTP " + res.status));
  return data;
}

function setAuthMode(mode) {
  authMode = mode;
  document.getElementById("tabLogin").classList.toggle("active", mode === "login");
  document.getElementById("tabReg").classList.toggle("active", mode === "register");
  document.getElementById("regNameWrap").classList.toggle("hide", mode !== "register");
  document.getElementById("authTitle").textContent = mode === "register" ? "Регистрация аккаунта" : (isAdminPath ? "Вход в админ-панель" : "Вход в систему");
  document.getElementById("authSubmitBtn").textContent = mode === "register" ? "Зарегистрироваться" : "Войти";
  showMsg("authMsg", "", false);
}

async function submitAuth() {
  const login = document.getElementById("authLogin").value.trim();
  const password = document.getElementById("authPass").value;
  const display_name = document.getElementById("authName").value.trim();
  try {
    const ep = authMode === "register" ? "/api/auth/register" : "/api/auth/login";
    const data = await api(ep, {
      method: "POST",
      body: JSON.stringify({ login, password, display_name })
    });
    authToken = data.token;
    sessionStorage.setItem("gdz_bot_token", authToken);
    currentUser = data.user;
    renderApp();
  } catch (e) {
    showMsg("authMsg", e.message, true);
  }
}

async function doLogout() {
  try { await api("/api/auth/logout", { method: "POST" }); } catch (_) {}
  authToken = "";
  currentUser = null;
  sessionStorage.removeItem("gdz_bot_token");
  await bootstrap();
}

function hasPerm(perm) {
  if (!currentUser) return false;
  if (currentUser.role === "SUPER_ADMIN") return true;
  if (currentUser.role !== "MODERATOR") return false;
  return !!(currentUser.permissions && currentUser.permissions[perm]);
}

async function bootstrap() {
  let st = { has_super_admin: true };
  try { st = await api("/api/auth/status"); } catch (_) {}
  const hint = document.getElementById("bootstrapHint");
  if (!st.has_super_admin) {
    hint.textContent = "База администраторов пуста: первый зарегистрированный аккаунт станет Супер-Администратором!";
    hint.classList.remove("hide");
    if (!isAdminPath) setAuthMode("register");
  } else {
    hint.classList.add("hide");
  }

  if (authToken) {
    try {
      const me = await api("/api/auth/me");
      currentUser = me.user;
    } catch (_) {
      authToken = "";
      currentUser = null;
      sessionStorage.removeItem("gdz_bot_token");
    }
  }
  renderApp();
}

function renderApp() {
  const authCard = document.getElementById("authCard");
  const deniedCard = document.getElementById("deniedCard");
  const panelView = document.getElementById("panelView");
  const badge = document.getElementById("userBadge");
  const logoutBtn = document.getElementById("logoutBtn");

  authCard.classList.add("hide");
  deniedCard.classList.add("hide");
  panelView.classList.add("hide");
  badge.classList.add("hide");
  logoutBtn.classList.add("hide");

  if (!currentUser) {
    authCard.classList.remove("hide");
    return;
  }

  badge.classList.remove("hide");
  logoutBtn.classList.remove("hide");
  badge.textContent = `${currentUser.display_name} (@${currentUser.login}) · ${currentUser.role}`;
  badge.className = "pill " + (
    currentUser.role === "SUPER_ADMIN" ? "super" :
    currentUser.role === "MODERATOR" ? "mod" : "user"
  );

  if (currentUser.role !== "SUPER_ADMIN" && currentUser.role !== "MODERATOR") {
    deniedCard.classList.remove("hide");
    return;
  }

  panelView.classList.remove("hide");
  buildTabs();
}

function buildTabs() {
  const tabs = [];
  if (hasPerm("view_stats")) tabs.push({ id: "stats", label: "📊 Доходы и обзор" });
  if (hasPerm("view_users")) tabs.push({ id: "users", label: "👥 Пользователи бота" });
  if (hasPerm("view_orders")) tabs.push({ id: "orders", label: "🧾 Заказы Stars" });
  if (hasPerm("send_dm") || hasPerm("send_broadcast")) tabs.push({ id: "messages", label: "✉️ Сообщения и рассылка" });
  if (currentUser.role === "SUPER_ADMIN") tabs.push({ id: "admins", label: "🛡 Модераторы и права" });

  const nav = document.getElementById("navTabs");
  nav.innerHTML = "";
  if (!tabs.length) {
    showMsg("panelAlert", "У вас роль Модератор, но пока не включено ни одно право. Обратитесь к Супер-Админу.", true);
    return;
  }
  showMsg("panelAlert", "", false);

  if (!tabs.some(t => t.id === activeTab)) activeTab = tabs[0].id;
  for (const t of tabs) {
    const b = el("button", t.label, "tab" + (t.id === activeTab ? " active" : ""));
    b.onclick = () => { activeTab = t.id; buildTabs(); };
    nav.appendChild(b);
  }
  loadActiveTab();
}

function hideAllSections() {
  ["secStats", "secUsers", "secOrders", "secMessages", "secAdmins"].forEach(id => {
    document.getElementById(id).classList.add("hide");
  });
}

async function loadActiveTab() {
  hideAllSections();
  try {
    if (activeTab === "stats") await renderStats();
    else if (activeTab === "users") await renderUsers();
    else if (activeTab === "orders") await renderOrders();
    else if (activeTab === "messages") await renderMessages();
    else if (activeTab === "admins") await renderAdmins();
  } catch (e) {
    showMsg("panelAlert", e.message, true);
  }
}

async function renderStats() {
  const box = document.getElementById("secStats");
  box.classList.remove("hide");
  box.innerHTML = "<div class='card'>Загрузка аналитики...</div>";
  const d = await api("/api/stats");
  box.innerHTML = "";

  const kpiCard = el("div", null, "card");
  kpiCard.appendChild(el("h3", "Доходы в Telegram Stars ⭐ и завершённые сделки", null));
  const grid = el("div", null, "grid");
  const blocks = [
    ["Сегодня (МСК)", `⭐ ${d.day.stars}`, `Сделок: ${d.day.deals}`],
    ["За неделю (7 дн.)", `⭐ ${d.week.stars}`, `Сделок: ${d.week.deals}`],
    ["За месяц (30 дн.)", `⭐ ${d.month.stars}`, `Сделок: ${d.month.deals}`],
    ["За всё время", `⭐ ${d.all.stars}`, `Завершено сделок: ${d.all.deals}`],
    ["Пользователей бота", `${d.bot_users_count}`, `Оплативших: ${d.paying_users_count}`],
    ["Активные / Отменённые", `${d.pending_count} / ${d.cancelled_count}`, `В ожидании / Отменено`],
  ];
  for (const [lbl, val, sub] of blocks) {
    const k = el("div", null, "kpi");
    k.appendChild(el("div", lbl, "lbl"));
    k.appendChild(el("div", val, "val"));
    k.appendChild(el("div", sub, "sub"));
    grid.appendChild(k);
  }
  kpiCard.appendChild(grid);
  box.appendChild(kpiCard);

  const brCard = el("div", null, "card");
  brCard.appendChild(el("h3", "Разбивка доходов по типам покупок", null));
  const tw = el("div", null, "table-wrap");
  const tbl = el("table");
  tbl.innerHTML = "<thead><tr><th>Категория</th><th>Завершено сделок</th><th>Заработано ⭐</th></tr></thead>";
  const tb = el("tbody");
  for (const row of (d.by_kind || [])) {
    const tr = el("tr");
    tr.appendChild(el("td", row.kind_label));
    tr.appendChild(el("td", row.deals));
    tr.appendChild(el("td", "⭐ " + row.stars));
    tb.appendChild(tr);
  }
  tbl.appendChild(tb);
  tw.appendChild(tbl);
  brCard.appendChild(tw);
  box.appendChild(brCard);
}

async function renderUsers() {
  const box = document.getElementById("secUsers");
  box.classList.remove("hide");
  box.innerHTML = "<div class='card'>Загрузка пользователей бота...</div>";
  const d = await api("/api/users");
  cachedUsers = d.users || [];
  box.innerHTML = "";

  const card = el("div", null, "card");
  card.appendChild(el("h3", `Пользователи бота (${cachedUsers.length})`, null));
  const search = el("input");
  search.placeholder = "Поиск по нику в GDZgo, Telegram @username, имени или TG ID...";
  card.appendChild(search);

  const tw = el("div", null, "table-wrap");
  const tbl = el("table");
  tbl.innerHTML = "<thead><tr><th>Telegram</th><th>Аккаунт GDZgo</th><th>Потрачено ⭐</th><th>Сделок</th><th>Последний визит</th><th>Действия</th></tr></thead>";
  const tb = el("tbody");

  function drawRows(q) {
    tb.innerHTML = "";
    const needle = (q || "").trim().toLowerCase();
    for (const u of cachedUsers) {
      const hay = `${u.tg_user_id} ${u.tg_username} ${u.first_name} ${u.last_name} ${u.gdz_login} ${u.gdz_full_name}`.toLowerCase();
      if (needle && !hay.includes(needle)) continue;
      const tr = el("tr");
      const tgName = [u.first_name, u.last_name].filter(Boolean).join(" ") || "Без имени";
      const tgTd = el("td");
      tgTd.appendChild(el("div", tgName));
      tgTd.appendChild(el("div", (u.tg_username ? "@" + u.tg_username : "без @") + " · ID " + u.tg_user_id, "muted"));

      const gdzTd = el("td");
      gdzTd.appendChild(el("div", u.gdz_login ? ("@" + u.gdz_login) : "Не привязан"));
      if (u.gdz_full_name || u.gdz_class) {
        gdzTd.appendChild(el("div", `${u.gdz_full_name || ""} ${u.gdz_class ? "(" + u.gdz_class + ")" : ""}`.trim(), "muted"));
      }

      tr.appendChild(tgTd);
      tr.appendChild(gdzTd);
      tr.appendChild(el("td", "⭐ " + u.total_stars_spent));
      tr.appendChild(el("td", u.paid_orders_count));
      tr.appendChild(el("td", fmtTime(u.last_seen_ms)));

      const act = el("td", null, "row-actions");
      const btnHist = el("button", "История ⭐", "sec");
      btnHist.onclick = () => openUserModal(u);
      act.appendChild(btnHist);
      if (hasPerm("send_dm")) {
        const btnDm = el("button", "Написать");
        btnDm.onclick = () => jumpToDm(u.tg_user_id);
        act.appendChild(btnDm);
      }
      tr.appendChild(act);
      tb.appendChild(tr);
    }
  }

  search.oninput = () => drawRows(search.value);
  drawRows("");
  tbl.appendChild(tb);
  tw.appendChild(tbl);
  card.appendChild(tw);
  box.appendChild(card);
}

async function openUserModal(u) {
  document.getElementById("userModalBg").classList.add("open");
  document.getElementById("modalTitle").textContent = `Пользователь: ${u.tg_username ? "@" + u.tg_username : u.tg_user_id}`;
  const body = document.getElementById("modalBody");
  body.innerHTML = "<p class='muted'>Загрузка истории покупок...</p>";
  try {
    const d = await api(`/api/users/${u.tg_user_id}/orders`);
    body.innerHTML = "";
    const info = el("div", null, "card");
    info.appendChild(el("div", `Telegram ID: ${u.tg_user_id} | Ник: ${u.tg_username ? "@" + u.tg_username : "—"}`));
    info.appendChild(el("div", `Ник в GDZgo: ${u.gdz_login ? "@" + u.gdz_login : "Не привязан"} · Имя: ${u.gdz_full_name || "—"}`));
    info.appendChild(el("div", `Всего потрачено: ⭐ ${u.total_stars_spent} (${u.paid_orders_count} оплат)`));
    if (u.gdz_login) {
      info.appendChild(el("div", `Баланс монет: ${u.gdz_coins} · Premium: ${u.gdz_vip ? "Активен" : "Нет"}`, "muted"));
    }
    body.appendChild(info);

    const hTitle = el("h4", "Полная история покупок за Stars ⭐", null);
    body.appendChild(hTitle);

    const orders = d.orders || [];
    if (!orders.length) {
      body.appendChild(el("p", "Покупок пока не было.", "muted"));
      return;
    }
    const tw = el("div", null, "table-wrap");
    const tbl = el("table");
    tbl.innerHTML = "<thead><tr><th>Время (МСК)</th><th>Товар</th><th>Сумма</th><th>Код</th><th>Статус</th></tr></thead>";
    const tb = el("tbody");
    for (const o of orders) {
      const tr = el("tr");
      tr.appendChild(el("td", fmtTime(o.paid_ms || o.created_ms)));
      tr.appendChild(el("td", o.item_summary));
      tr.appendChild(el("td", "⭐ " + o.stars_amount));
      tr.appendChild(el("td", o.pay_code));
      tr.appendChild(el("td", o.status_tag));
      tb.appendChild(tr);
    }
    tbl.appendChild(tb);
    tw.appendChild(tbl);
    body.appendChild(tw);
  } catch (e) {
    body.innerHTML = "";
    body.appendChild(el("div", e.message, "msg err"));
  }
}

function closeModal() {
  document.getElementById("userModalBg").classList.remove("open");
}

function jumpToDm(tgUserId) {
  activeTab = "messages";
  buildTabs();
  setTimeout(() => {
    const inp = document.getElementById("dmTargetId");
    if (inp) inp.value = String(tgUserId);
  }, 150);
}

async function renderOrders() {
  const box = document.getElementById("secOrders");
  box.classList.remove("hide");
  box.innerHTML = "<div class='card'>Загрузка заказов...</div>";
  const d = await api("/api/orders");
  box.innerHTML = "";
  const card = el("div", null, "card");
  card.appendChild(el("h3", "Последние заказы Telegram Stars (до 150)", null));
  const tw = el("div", null, "table-wrap");
  const tbl = el("table");
  tbl.innerHTML = "<thead><tr><th>ID</th><th>Время (МСК)</th><th>GDZgo / TG</th><th>Товар</th><th>⭐</th><th>Статус</th><th></th></tr></thead>";
  const tb = el("tbody");
  for (const o of (d.orders || [])) {
    const tr = el("tr");
    tr.appendChild(el("td", "#" + o.order_uid));
    tr.appendChild(el("td", fmtTime(o.paid_ms || o.created_ms)));
    tr.appendChild(el("td", `@${o.buyer_login || "?"} (TG: ${o.telegram_user_id || 0})`));
    tr.appendChild(el("td", `${o.item_summary} [${o.pay_code}]`));
    tr.appendChild(el("td", "⭐ " + o.stars_amount));
    tr.appendChild(el("td", o.status_tag));
    const tdAct = el("td");
    if (o.status_tag === "PENDING" && hasPerm("manage_orders")) {
      const btn = el("button", "Отменить", "danger");
      btn.onclick = async () => {
        await api("/api/orders/cancel", { method: "POST", body: JSON.stringify({ order_uid: o.order_uid }) });
        await renderOrders();
      };
      tdAct.appendChild(btn);
    }
    tr.appendChild(tdAct);
    tb.appendChild(tr);
  }
  tbl.appendChild(tb);
  tw.appendChild(tbl);
  card.appendChild(tw);
  box.appendChild(card);
}

async function renderMessages() {
  const box = document.getElementById("secMessages");
  box.classList.remove("hide");
  box.innerHTML = "<div class='card'>Загрузка...</div>";
  const [hist, usrResp] = await Promise.all([
    api("/api/messages/history"),
    hasPerm("view_users") ? api("/api/users") : Promise.resolve({ users: cachedUsers })
  ]);
  const usersList = usrResp.users || [];
  box.innerHTML = "";

  if (hasPerm("send_dm")) {
    const dmCard = el("div", null, "card");
    dmCard.appendChild(el("h3", "Личное сообщение конкретному пользователю", null));
    if (usersList.length) {
      const selLbl = el("label", "Быстрый выбор из пользователей бота:");
      const sel = el("select");
      const opt0 = el("option", "— Выберите или введите Telegram ID ниже —");
      opt0.value = "";
      sel.appendChild(opt0);
      for (const u of usersList) {
        const op = el("option", `${u.tg_username ? "@" + u.tg_username : u.first_name || "User"} (GDZgo: @${u.gdz_login || "—"}) · ID ${u.tg_user_id}`);
        op.value = String(u.tg_user_id);
        sel.appendChild(op);
      }
      sel.onchange = () => { if (sel.value) document.getElementById("dmTargetId").value = sel.value; };
      dmCard.appendChild(selLbl);
      dmCard.appendChild(sel);
    }
    dmCard.appendChild(el("label", "Telegram User ID:"));
    const tid = el("input"); tid.id = "dmTargetId"; tid.placeholder = "например: 123456789";
    dmCard.appendChild(tid);
    dmCard.appendChild(el("label", "Текст сообщения:"));
    const txt = el("textarea"); txt.id = "dmText"; txt.placeholder = "Введите сообщение пользователю...";
    dmCard.appendChild(txt);
    const dmRes = el("div"); dmRes.id = "dmRes";
    dmCard.appendChild(dmRes);
    const btn = el("button", "Отправить пользователю");
    btn.onclick = async () => {
      try {
        const res = await api("/api/messages/dm", {
          method: "POST",
          body: JSON.stringify({ tg_user_id: Number(tid.value.trim()), text: txt.value })
        });
        txt.value = "";
        showMsg("dmRes", res.message || "Отправлено!", false);
        await renderMessages();
      } catch (e) {
        showMsg("dmRes", e.message, true);
      }
    };
    dmCard.appendChild(btn);
    box.appendChild(dmCard);
  }

  if (hasPerm("send_broadcast")) {
    const bcCard = el("div", null, "card");
    bcCard.appendChild(el("h3", "Рассылка всем пользователям бота", null));
    bcCard.appendChild(el("p", "Сообщение получат все пользователи из базы бота (banka_bot_users).", "muted"));
    const bTxt = el("textarea"); bTxt.id = "bcText"; bTxt.placeholder = "Текст массовой рассылки...";
    bcCard.appendChild(bTxt);
    const bcRes = el("div"); bcRes.id = "bcRes";
    bcCard.appendChild(bcRes);
    const bBtn = el("button", "Запустить рассылку всем");
    bBtn.onclick = async () => {
      if (!confirm("Отправить это сообщение ВСЕМ пользователям бота?")) return;
      bBtn.disabled = true;
      try {
        const res = await api("/api/messages/broadcast", {
          method: "POST",
          body: JSON.stringify({ text: bTxt.value })
        });
        bTxt.value = "";
        showMsg("bcRes", `Рассылка завершена: доставлено ${res.sent}, ошибок ${res.failed}.`, false);
        await renderMessages();
      } catch (e) {
        showMsg("bcRes", e.message, true);
      } finally {
        bBtn.disabled = false;
      }
    };
    bcCard.appendChild(bBtn);
    box.appendChild(bcCard);
  }

  const hCard = el("div", null, "card");
  hCard.appendChild(el("h3", "Журнал отправленных сообщений и рассылок", null));
  const tw = el("div", null, "table-wrap");
  const tbl = el("table");
  tbl.innerHTML = "<thead><tr><th>Время (МСК)</th><th>Тип</th><th>Отправитель</th><th>Получатель / Охват</th><th>Текст</th></tr></thead>";
  const tb = el("tbody");
  for (const r of (hist.logs || [])) {
    const tr = el("tr");
    tr.appendChild(el("td", fmtTime(r.created_ms)));
    tr.appendChild(el("td", r.kind === "BROADCAST" ? "Рассылка" : "Личное"));
    tr.appendChild(el("td", "@" + r.sender_login));
    tr.appendChild(el("td", r.kind === "BROADCAST" ? `Доставлено: ${r.sent_count}, ошибок: ${r.failed_count}` : `TG ID ${r.target_tg_user_id}`));
    tr.appendChild(el("td", r.message_text));
    tb.appendChild(tr);
  }
  tbl.appendChild(tb);
  tw.appendChild(tbl);
  hCard.appendChild(tw);
  box.appendChild(hCard);
}

async function renderAdmins() {
  const box = document.getElementById("secAdmins");
  box.classList.remove("hide");
  box.innerHTML = "<div class='card'>Загрузка списка аккаунтов...</div>";
  const d = await api("/api/admins");
  box.innerHTML = "";

  const card = el("div", null, "card");
  card.appendChild(el("h3", "Управление модераторами и кастомными правами", null));
  card.appendChild(el("p", "Обычные пользователи после регистрации видят сообщение «Вы не админ и не модератор». Назначьте роль MODERATOR и отметьте нужные права.", "muted"));

  for (const acc of (d.accounts || [])) {
    const item = el("div", null, "kpi");
    item.style.marginBottom = "12px";

    const top = el("div");
    top.style.display = "flex";
    top.style.justifyContent = "space-between";
    top.style.flexWrap = "wrap";
    top.style.gap = "8px";
    top.appendChild(el("strong", `${acc.display_name} (@${acc.login}) — ${acc.role}`));
    top.appendChild(el("span", `Регистрация: ${fmtTime(acc.created_ms)}`, "muted"));
    item.appendChild(top);

    if (acc.role === "SUPER_ADMIN") {
      item.appendChild(el("div", "Супер-Администратор имеет все права и не может быть понижен.", "muted"));
      card.appendChild(item);
      continue;
    }

    const roleSel = el("select");
    roleSel.style.maxWidth = "260px";
    [["USER", "USER (Нет доступа)"], ["MODERATOR", "MODERATOR (Доступ по правам)"]].forEach(([rv, rl]) => {
      const op = el("option", rl);
      op.value = rv;
      if (acc.role === rv) op.selected = true;
      roleSel.appendChild(op);
    });
    item.appendChild(roleSel);

    const pGrid = el("div", null, "perm-grid");
    const checks = {};
    for (const [pk, pl] of Object.entries(PERM_LABELS)) {
      const lbl = el("label", null, "perm-item");
      const cb = el("input");
      cb.type = "checkbox";
      cb.checked = !!(acc.permissions && acc.permissions[pk]);
      checks[pk] = cb;
      lbl.appendChild(cb);
      lbl.appendChild(el("span", pl));
      pGrid.appendChild(lbl);
    }
    item.appendChild(pGrid);

    const saveRow = el("div", null, "row-actions");
    saveRow.style.marginTop = "10px";
    const saveBtn = el("button", "Сохранить роль и права");
    saveBtn.onclick = async () => {
      const perms = {};
      for (const k of Object.keys(checks)) perms[k] = checks[k].checked;
      await api("/api/admins/role", {
        method: "POST",
        body: JSON.stringify({ web_uid: acc.web_uid, role: roleSel.value, permissions: perms })
      });
      showMsg("panelAlert", `Права для @${acc.login} обновлены!`, false);
      await renderAdmins();
    };
    saveRow.appendChild(saveBtn);
    item.appendChild(saveRow);
    card.appendChild(item);
  }
  box.appendChild(card);
}

bootstrap();
</script>
</body>
</html>
"""


class PortalHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, code: int, obj: Any) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(self, code: int, body: str) -> None:
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0 or length > 256_000:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _current_web_user(self) -> dict[str, Any] | None:
        auth = (self.headers.get("Authorization") or "").strip()
        if not auth.lower().startswith("bearer "):
            return None
        token = auth[7:].strip()
        if not token:
            return None
        thash = hash_token(token)
        ts = now_ms()
        with db_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT a.*
                    FROM banka_bot_web_sessions s
                    JOIN banka_bot_web_admins a ON a.web_uid = s.web_uid
                    WHERE s.token_hash = %s AND s.expires_ms > %s
                    LIMIT 1;
                    """,
                    (thash, ts),
                )
                row = cur.fetchone()
                return serialize_admin(row) if row else None

    def _require_perm(self, perm: str | None = None) -> dict[str, Any] | None:
        user = self._current_web_user()
        if not user:
            self._send_json(401, {"error": "Требуется авторизация"})
            return None
        if user["role"] not in (ROLE_SUPER_ADMIN, ROLE_MODERATOR):
            self._send_json(403, {"error": "Вы не админ и не модератор"})
            return None
        if perm and not has_perm(user, perm):
            self._send_json(403, {"error": f"Недостаточно прав ({perm})"})
            return None
        return user

    def _send_bytes(self, code: int, content_type: str, payload: bytes, cors: bool = False) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        if cors:
            self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _request_origin(self) -> str:
        if PUBLIC_URL:
            return PUBLIC_URL
        host = (self.headers.get("Host") or "").strip()
        proto = (self.headers.get("X-Forwarded-Proto") or "https").strip()
        if host:
            return f"{proto}://{host}"
        return f"http://127.0.0.1:{PORT}"

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        qs = parse_qs(parsed.query)

        if path == "/health":
            self._send_json(200, {"ok": True})
            return

        if path == "/tonconnect-manifest.json":
            origin = self._request_origin()
            manifest = json.dumps({
                "url": origin,
                "name": "GDZgo",
                "iconUrl": f"{origin}/tonconnect-icon.png",
            }, ensure_ascii=False).encode("utf-8")
            self._send_bytes(200, "application/json; charset=utf-8", manifest, cors=True)
            return

        if path == "/tonconnect-icon.png":
            self._send_bytes(200, "image/png", TINY_PNG_ICON, cors=True)
            return

        if path == "/gram-open":
            wallet = (qs.get("w") or [""])[0].strip()[:128]
            nano_raw = (qs.get("a") or ["0"])[0].strip()
            nano = int(nano_raw) if nano_raw.isdigit() else 0
            memo = (qs.get("m") or [""])[0].strip()[:120]
            if not wallet or nano <= 0:
                self._send_html(400, "<h3>Некорректные параметры платежа GRAM</h3>")
                return
            gram_txt = gram_str_from_nano(nano)
            q_w = urllib.parse.quote(wallet, safe="")
            q_m = urllib.parse.quote(memo, safe="")
            ton_uri = f"ton://transfer/{q_w}?amount={nano}" + (f"&text={q_m}" if q_m else "")
            android_intent = (
                f"intent://transfer/{q_w}?amount={nano}" + (f"&text={q_m}" if q_m else "")
                + f"#Intent;scheme=ton;package=io.gramwallet.app;S.browser_fallback_url={urllib.parse.quote(GRAM_WALLET_PLAY_STORE, safe='')};end"
            )
            page_html = f"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Оплата в Gram Wallet — GDZgo</title>
<style>
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:18px;background:#070b14;color:#f8fafc;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}}
.card{{width:100%;max-width:440px;background:#0f172a;border:1px solid rgba(56,189,248,.35);border-radius:20px;padding:22px;box-shadow:0 16px 40px rgba(0,0,0,.45)}}
.btn{{display:block;width:100%;text-align:center;text-decoration:none;padding:13px 16px;border-radius:13px;font-weight:700;margin-top:10px;box-sizing:border-box;cursor:pointer;border:0}}
.pri{{background:linear-gradient(135deg,#22d3ee,#38bdf8);color:#04101d}}
.sec{{background:rgba(148,163,184,.16);color:#f8fafc;border:1px solid rgba(148,163,184,.3)}}
.mono{{font-family:monospace;font-size:12px;word-break:break-all;background:#070b14;padding:9px;border-radius:10px;border:1px solid rgba(148,163,184,.2)}}
</style></head><body>
<div class="card">
  <h2 style="margin:0 0 8px">📲 Открытие Gram Wallet</h2>
  <p style="color:#94a3b8;font-size:13.5px;margin:0 0 14px" id="statusTxt">Запускаем приложение Gram Wallet с заполненной суммой и комментарием...</p>
  <div class="mono"><b>Сумма:</b> {html.escape(gram_txt)} GRAM<br/><b>Кошелёк:</b> {html.escape(wallet)}<br/><b>Memo:</b> {html.escape(memo or '—')}</div>
  <a class="btn pri" id="openBtn" href="#">📲 Открыть Gram Wallet</a>
  <a class="btn sec" id="dlBtn" href="{html.escape(GRAM_WALLET_PLAY_STORE)}">⬇️ Скачать Gram Wallet</a>
  <button class="btn sec" onclick="navigator.clipboard?.writeText({json.dumps(wallet)});this.textContent='✅ Адрес скопирован'">📋 Скопировать кошелёк</button>
</div>
<script>
const tonUri = {json.dumps(ton_uri)};
const androidIntent = {json.dumps(android_intent)};
const playStore = {json.dumps(GRAM_WALLET_PLAY_STORE)};
const downloadHub = {json.dumps(GRAM_WALLET_DOWNLOAD_HUB)};
const ua = (navigator.userAgent || '').toLowerCase();
const isAndroid = ua.includes('android');
const isIos = /iphone|ipad|ipod/.test(ua);
const fallbackUrl = isAndroid ? playStore : downloadHub;
document.getElementById('openBtn').href = isAndroid ? androidIntent : tonUri;
document.getElementById('dlBtn').href = fallbackUrl;

let leftApp = false;
const markLeft = () => {{ leftApp = true; }};
document.addEventListener('visibilitychange', () => {{ if (document.hidden) markLeft(); }});
window.addEventListener('pagehide', markLeft);
window.addEventListener('blur', markLeft);

function launch() {{
  try {{
    if (isAndroid) {{
      window.location.href = androidIntent;
    }} else if (isIos) {{
      window.location.href = tonUri;
    }} else {{
      window.location.href = tonUri;
    }}
  }} catch (e) {{}}
  setTimeout(() => {{
    if (!leftApp && !document.hidden) {{
      document.getElementById('statusTxt').textContent = 'Приложение Gram Wallet не обнаружено — переходим на страницу скачивания...';
      window.location.href = fallbackUrl;
    }}
  }}, 1700);
}}
setTimeout(launch, 120);
</script></body></html>"""
            self._send_html(200, page_html)
            return

        if path == "/tg-wallet-pay":
            try:
                oid = int((qs.get("order_id") or ["0"])[0])
            except Exception:
                oid = 0
            sig = (qs.get("sig") or [""])[0].strip()
            if not verify_gram_order_sig(oid, sig):
                self._send_html(403, "<h3>Неверная подпись заказа</h3>")
                return
            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT o.*, COALESCE(b.title_txt,'') AS bg_title FROM banka_crypto_orders o LEFT JOIN banka_shop_backgrounds b ON b.bg_uid=o.target_bg_id WHERE o.order_uid=%s;",
                        (oid,),
                    )
                    ord_row = cur.fetchone()
            if not ord_row:
                self._send_html(404, "<h3>Заказ не найден</h3>")
                return
            wallet = str(ord_row["wallet_addr"]).strip()
            nano = int(ord_row["amount_gram_nano"])
            gram_txt = gram_str_from_nano(nano)
            memo = str(ord_row["memo_tag"]).strip()
            exp_rub = float(ord_row.get("expected_rub") or 0.0)
            is_sbx = bool(ord_row.get("is_sandbox"))
            status_tag = str(ord_row.get("status_tag") or "PENDING").upper()
            comment_boc = encode_ton_comment_boc(memo)
            origin = self._request_origin()
            item_title = describe_gram_order(ord_row)
            page_html = f"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1"/>
<title>Оплата GRAM через @wallet — GDZgo</title>
<script src="https://telegram.org/js/telegram-web-app.js"></script>
<script src="https://unpkg.com/@tonconnect/ui@2.0.9/dist/tonconnect-ui.min.js"></script>
<style>
body{{margin:0;min-height:100vh;padding:16px;background:var(--tg-theme-bg-color,#070b14);color:var(--tg-theme-text-color,#f8fafc);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;box-sizing:border-box}}
.card{{max-width:460px;margin:0 auto;background:rgba(15,23,42,.92);border:1px solid rgba(56,189,248,.35);border-radius:20px;padding:18px}}
.row{{display:flex;justify-content:space-between;gap:8px;margin:6px 0;font-size:13.5px}}
.mono{{font-family:monospace;font-size:12px;word-break:break-all;background:rgba(0,0,0,.35);padding:9px;border-radius:10px;margin:8px 0}}
.btn{{display:block;width:100%;text-align:center;text-decoration:none;padding:13px 16px;border-radius:13px;font-weight:700;margin-top:10px;box-sizing:border-box;cursor:pointer;border:0;font-size:14.5px}}
.pri{{background:linear-gradient(135deg,#22d3ee,#38bdf8);color:#04101d}}
.ok{{background:linear-gradient(135deg,#10b981,#34d399);color:#04101d}}
.gold{{background:linear-gradient(135deg,#f59e0b,#fbbf24);color:#04101d}}
.sec{{background:rgba(148,163,184,.18);color:#f8fafc;border:1px solid rgba(148,163,184,.3)}}
.badge{{display:inline-block;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:700;background:rgba(56,189,248,.2);color:#38bdf8}}
</style></head><body>
<div class="card">
  <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
    <h2 style="margin:0;font-size:18px">👛 Telegram @wallet</h2>
    <span class="badge">{'✅ Оплачено' if status_tag == 'PAID' else ('🧪 Sandbox' if is_sbx else 'GRAM / TON')}</span>
  </div>
  <p id="statusBox" style="color:#94a3b8;font-size:13.5px;margin:8px 0 12px">{'Заказ уже оплачен и активирован!' if status_tag == 'PAID' else 'Подключаем внутренний кошелёк Telegram (@wallet) и открываем счёт на оплату...'}</p>
  <div class="row"><span>Товар:</span><b>{html.escape(item_title)}</b></div>
  <div class="row"><span>Сумма:</span><b style="color:#22d3ee">{html.escape(gram_txt)} GRAM (~{exp_rub:.2f} ₽)</b></div>
  <div class="row"><span>Memo:</span><b style="color:#fbbf24">{html.escape(memo)}</b></div>
  <div class="mono">{html.escape(wallet)}</div>
  <button class="btn pri" id="payWalletBtn" onclick="payViaTelegramWallet()">👛 Открыть @wallet и оплатить</button>
  <button class="btn ok" id="chkBtn" onclick="checkOrderStatus(false)">🔍 Проверить оплату</button>
  {'<button class="btn gold" id="sbxBtn" onclick="paySandbox()">🧪 Оплатить в Sandbox</button>' if is_sbx else ''}
  <a class="btn sec" href="https://t.me/wallet" target="_blank">↗️ Открыть @wallet вручную</a>
</div>
<script>
const tg = window.Telegram && window.Telegram.WebApp;
if (tg) {{ try {{ tg.ready(); tg.expand(); }} catch(e){{}} }}
const ORDER_ID = {oid};
const ORDER_SIG = {json.dumps(sig)};
const WALLET_ADDR = {json.dumps(wallet)};
const AMOUNT_NANO = {json.dumps(str(nano))};
const COMMENT_BOC = {json.dumps(comment_boc)};
const MANIFEST_URL = {json.dumps(origin + '/tonconnect-manifest.json')};
const IS_SANDBOX = {'true' if is_sbx else 'false'};
let ALREADY_PAID = {'true' if status_tag == 'PAID' else 'false'};
let tcUi = null;
let autoTxTriggered = false;
let pollTimer = null;

function setStatus(txt) {{
  document.getElementById('statusBox').textContent = txt;
}}

function ensureTc() {{
  if (!tcUi && window.TON_CONNECT_UI && window.TON_CONNECT_UI.TonConnectUI) {{
    tcUi = new window.TON_CONNECT_UI.TonConnectUI({{ manifestUrl: MANIFEST_URL }});
    tcUi.onStatusChange((w) => {{
      if (w && !autoTxTriggered && !ALREADY_PAID) {{
        autoTxTriggered = true;
        sendTxNow();
      }}
    }});
  }}
  return tcUi;
}}

async function sendTxNow() {{
  const ui = ensureTc();
  if (!ui) return;
  try {{
    setStatus('Открываем подтверждение оплаты в @wallet — нажмите «Оплатить»...');
    await ui.sendTransaction({{
      validUntil: Math.floor(Date.now() / 1000) + 600,
      messages: [{{
        address: WALLET_ADDR,
        amount: AMOUNT_NANO,
        payload: COMMENT_BOC
      }}]
    }});
    setStatus('Транзакция отправлена! Проверяем подтверждение в сети TON...');
    if (!pollTimer) pollTimer = setInterval(() => checkOrderStatus(true), 4000);
    setTimeout(() => checkOrderStatus(true), 2500);
  }} catch (e) {{
    autoTxTriggered = false;
    setStatus('Нажмите кнопку «Открыть @wallet и оплатить» для повтора.');
  }}
}}

async function payViaTelegramWallet() {{
  if (ALREADY_PAID) return;
  if (IS_SANDBOX) {{
    setStatus('Для тестового Sandbox-заказа используйте кнопку «Оплатить в Sandbox» ниже.');
    return;
  }}
  const ui = ensureTc();
  if (!ui) {{
    setStatus('Загрузка TON Connect... Если @wallet не открылся, нажмите ссылку ниже.');
    return;
  }}
  if (ui.connected) {{
    autoTxTriggered = true;
    await sendTxNow();
  }} else {{
    try {{
      autoTxTriggered = false;
      setStatus('Подключаем внутренний Telegram @wallet...');
      await ui.openSingleWalletModal('telegram-wallet');
    }} catch (err) {{
      try {{ await ui.openModal(); }} catch (e2) {{}}
    }}
  }}
}}

async function checkOrderStatus(silent) {{
  const btn = document.getElementById('chkBtn');
  if (!silent && btn) {{ btn.disabled = true; btn.textContent = 'Проверяем TON...'; }}
  try {{
    const r = await fetch('/api/bot-gram/check', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ order_id: ORDER_ID, sig: ORDER_SIG }})
    }});
    const d = await r.json();
    if (d.paid) {{
      ALREADY_PAID = true;
      if (pollTimer) {{ clearInterval(pollTimer); pollTimer = null; }}
      setStatus('✅ Оплата подтверждена! Покупка уже активирована на вашем аккаунте GDZgo.');
      if (tg) {{ try {{ tg.showAlert('✅ Оплата GRAM подтверждена!'); }} catch(e){{}} }}
      return;
    }}
    if (!silent) setStatus(d.message || 'Платёж ещё не найден, попробуйте через 10 секунд.');
  }} catch (e) {{
    if (!silent) setStatus('Ошибка проверки сети.');
  }} finally {{
    if (btn) {{ btn.disabled = false; btn.textContent = '🔍 Проверить оплату'; }}
  }}
}}

async function paySandbox() {{
  const btn = document.getElementById('sbxBtn');
  if (btn) btn.disabled = true;
  try {{
    const r = await fetch('/api/bot-gram/sandbox', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ order_id: ORDER_ID, sig: ORDER_SIG }})
    }});
    const d = await r.json();
    if (d.paid) {{
      ALREADY_PAID = true;
      setStatus('✅ Sandbox-оплата выполнена! Покупка активирована.');
      if (tg) {{ try {{ tg.showAlert('✅ Sandbox-оплата выполнена!'); }} catch(e){{}} }}
    }} else {{
      setStatus(d.message || 'Ошибка Sandbox.');
    }}
  }} catch (e) {{
    setStatus('Ошибка Sandbox.');
  }} finally {{
    if (btn) btn.disabled = false;
  }}
}}

if (!ALREADY_PAID && !IS_SANDBOX) {{
  setTimeout(payViaTelegramWallet, 350);
}}
</script></body></html>"""
            self._send_html(200, page_html)
            return

        if path in ("/", "/admin"):
            self._send_html(200, HTML_PAGE)
            return

        if path == "/api/auth/status":
            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1 FROM banka_bot_web_admins WHERE role = %s LIMIT 1;", (ROLE_SUPER_ADMIN,))
                    has_super = cur.fetchone() is not None
            self._send_json(200, {"has_super_admin": has_super})
            return

        if path == "/api/auth/me":
            user = self._current_web_user()
            if not user:
                self._send_json(401, {"error": "Не авторизован"})
                return
            self._send_json(200, {"user": user})
            return

        if path == "/api/stats":
            if not self._require_perm("view_stats"):
                return
            now_msk = datetime.now(MSK_TZ)
            today_mid = now_msk.replace(hour=0, minute=0, second=0, microsecond=0)
            day_ms = int(today_mid.timestamp() * 1000)
            week_ms = now_ms() - 7 * 86_400_000
            month_ms = now_ms() - 30 * 86_400_000

            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT
                            COUNT(*) FILTER (WHERE status_tag = 'PAID') AS all_deals,
                            COALESCE(SUM(stars_amount) FILTER (WHERE status_tag = 'PAID'), 0) AS all_stars,
                            COUNT(*) FILTER (WHERE status_tag = 'PAID' AND COALESCE(paid_ms, created_ms) >= %s) AS day_deals,
                            COALESCE(SUM(stars_amount) FILTER (WHERE status_tag = 'PAID' AND COALESCE(paid_ms, created_ms) >= %s), 0) AS day_stars,
                            COUNT(*) FILTER (WHERE status_tag = 'PAID' AND COALESCE(paid_ms, created_ms) >= %s) AS week_deals,
                            COALESCE(SUM(stars_amount) FILTER (WHERE status_tag = 'PAID' AND COALESCE(paid_ms, created_ms) >= %s), 0) AS week_stars,
                            COUNT(*) FILTER (WHERE status_tag = 'PAID' AND COALESCE(paid_ms, created_ms) >= %s) AS month_deals,
                            COALESCE(SUM(stars_amount) FILTER (WHERE status_tag = 'PAID' AND COALESCE(paid_ms, created_ms) >= %s), 0) AS month_stars,
                            COUNT(*) FILTER (WHERE status_tag = 'PENDING') AS pending_count,
                            COUNT(*) FILTER (WHERE status_tag = 'CANCELLED') AS cancelled_count,
                            COUNT(DISTINCT buyer_uid) FILTER (WHERE status_tag = 'PAID') AS paying_users
                        FROM banka_stars_orders;
                        """,
                        (day_ms, day_ms, week_ms, week_ms, month_ms, month_ms),
                    )
                    agg = cur.fetchone() or {}
                    cur.execute("SELECT COUNT(*) AS cnt FROM banka_bot_users;")
                    bot_users_cnt = int((cur.fetchone() or {}).get("cnt") or 0)
                    cur.execute(
                        """
                        SELECT item_kind,
                               COUNT(*) AS deals,
                               COALESCE(SUM(stars_amount), 0) AS stars
                        FROM banka_stars_orders
                        WHERE status_tag = 'PAID'
                        GROUP BY item_kind
                        ORDER BY stars DESC;
                        """
                    )
                    by_kind_rows = cur.fetchall()

            kind_names = {
                "PREMIUM_10": "Premium 10 дней",
                "PREMIUM_30": "Premium 30 дней",
                "COINS": "Монеты GDZgo",
                "BACKGROUND": "Фоны профиля",
            }
            self._send_json(
                200,
                {
                    "day": {"deals": int(agg.get("day_deals") or 0), "stars": int(agg.get("day_stars") or 0)},
                    "week": {"deals": int(agg.get("week_deals") or 0), "stars": int(agg.get("week_stars") or 0)},
                    "month": {"deals": int(agg.get("month_deals") or 0), "stars": int(agg.get("month_stars") or 0)},
                    "all": {"deals": int(agg.get("all_deals") or 0), "stars": int(agg.get("all_stars") or 0)},
                    "pending_count": int(agg.get("pending_count") or 0),
                    "cancelled_count": int(agg.get("cancelled_count") or 0),
                    "paying_users_count": int(agg.get("paying_users") or 0),
                    "bot_users_count": bot_users_cnt,
                    "by_kind": [
                        {
                            "item_kind": r["item_kind"],
                            "kind_label": kind_names.get(str(r["item_kind"]).upper(), str(r["item_kind"])),
                            "deals": int(r["deals"]),
                            "stars": int(r["stars"]),
                        }
                        for r in by_kind_rows
                    ],
                },
            )
            return

        if path == "/api/users":
            if not self._require_perm("view_users"):
                return
            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        WITH ord_agg AS (
                            SELECT telegram_user_id,
                                   COALESCE(SUM(stars_amount) FILTER (WHERE status_tag = 'PAID'), 0) AS spent_stars,
                                   COUNT(*) FILTER (WHERE status_tag = 'PAID') AS paid_cnt,
                                   MAX(buyer_uid) AS last_buyer_uid,
                                   MAX(buyer_login) FILTER (WHERE buyer_login <> '') AS last_buyer_login
                            FROM banka_stars_orders
                            WHERE telegram_user_id > 0
                            GROUP BY telegram_user_id
                        )
                        SELECT bu.tg_user_id, bu.tg_username,
                               COALESCE(NULLIF(bu.first_name, ''), bu.tg_first_name, '') AS first_name,
                               COALESCE(NULLIF(bu.last_name, ''), bu.tg_last_name, '') AS last_name,
                               bu.first_seen_ms, bu.last_seen_ms,
                               COALESCE(NULLIF(bu.linked_gdz_uid, 0), NULLIF(bu.gdz_user_id, 0), oa.last_buyer_uid, 0) AS resolved_uid,
                               COALESCE(NULLIF(bu.linked_gdz_login, ''), NULLIF(bu.gdz_login, ''), oa.last_buyer_login, '') AS fallback_login,
                               COALESCE(oa.spent_stars, 0) AS total_stars_spent,
                               COALESCE(oa.paid_cnt, 0) AS paid_orders_count,
                               p.entry_tag AS p_login,
                               p.title_first AS p_first,
                               p.title_last AS p_last,
                               p.cohort_code AS p_class,
                               COALESCE(p.vip_flag, FALSE) AS p_vip,
                               COALESCE(p.vault_tokens, 0) AS p_coins
                        FROM banka_bot_users bu
                        LEFT JOIN ord_agg oa ON oa.telegram_user_id = bu.tg_user_id
                        LEFT JOIN banka_profiles_vault p
                               ON p.rec_uid = COALESCE(NULLIF(bu.linked_gdz_uid, 0), NULLIF(bu.gdz_user_id, 0), oa.last_buyer_uid, 0)
                        ORDER BY bu.last_seen_ms DESC
                        LIMIT 500;
                        """
                    )
                    rows = cur.fetchall()

            users_out = []
            for r in rows:
                full_name = f"{r.get('p_first') or ''} {r.get('p_last') or ''}".strip()
                users_out.append(
                    {
                        "tg_user_id": int(r["tg_user_id"]),
                        "tg_username": str(r.get("tg_username") or ""),
                        "first_name": str(r.get("first_name") or ""),
                        "last_name": str(r.get("last_name") or ""),
                        "first_seen_ms": int(r.get("first_seen_ms") or 0),
                        "last_seen_ms": int(r.get("last_seen_ms") or 0),
                        "gdz_uid": int(r.get("resolved_uid") or 0),
                        "gdz_login": str(r.get("p_login") or r.get("fallback_login") or ""),
                        "gdz_full_name": full_name,
                        "gdz_class": str(r.get("p_class") or ""),
                        "gdz_vip": bool(r.get("p_vip")),
                        "gdz_coins": int(r.get("p_coins") or 0),
                        "total_stars_spent": int(r.get("total_stars_spent") or 0),
                        "paid_orders_count": int(r.get("paid_orders_count") or 0),
                    }
                )
            self._send_json(200, {"users": users_out})
            return

        if path.startswith("/api/users/") and path.endswith("/orders"):
            if not (has_perm(self._current_web_user(), "view_users") or has_perm(self._current_web_user(), "view_orders")):
                self._require_perm("view_users")
                return
            try:
                tg_id = int(path.split("/")[3])
            except Exception:
                self._send_json(400, {"error": "Некорректный Telegram ID"})
                return
            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT COALESCE(NULLIF(linked_gdz_uid, 0), NULLIF(gdz_user_id, 0), 0) AS resolved_uid FROM banka_bot_users WHERE tg_user_id = %s;",
                        (tg_id,),
                    )
                    bu = cur.fetchone()
                    linked_uid = int(bu["resolved_uid"]) if bu else 0
                    cur.execute(
                        """
                        SELECT o.order_uid, o.pay_code, o.buyer_uid, o.buyer_login,
                               o.item_kind, o.plan_days, o.coins_amount, o.target_bg_id,
                               o.stars_amount, o.status_tag, o.telegram_user_id,
                               o.created_ms, o.paid_ms,
                               COALESCE(b.title_txt, '') AS bg_title
                        FROM banka_stars_orders o
                        LEFT JOIN banka_shop_backgrounds b ON b.bg_uid = o.target_bg_id
                        WHERE o.telegram_user_id = %s OR (%s > 0 AND o.buyer_uid = %s)
                        ORDER BY o.order_uid DESC
                        LIMIT 200;
                        """,
                        (tg_id, linked_uid, linked_uid),
                    )
                    rows = cur.fetchall()
            out = []
            for o in rows:
                summary, _ = describe_order(o)
                out.append(
                    {
                        "order_uid": int(o["order_uid"]),
                        "pay_code": str(o["pay_code"]),
                        "stars_amount": int(o["stars_amount"]),
                        "status_tag": str(o["status_tag"]),
                        "item_summary": summary,
                        "created_ms": int(o["created_ms"]),
                        "paid_ms": int(o["paid_ms"]) if o["paid_ms"] else None,
                    }
                )
            self._send_json(200, {"orders": out})
            return

        if path == "/api/orders":
            if not self._require_perm("view_orders"):
                return
            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT o.order_uid, o.pay_code, o.buyer_uid, o.buyer_login,
                               o.item_kind, o.plan_days, o.coins_amount, o.target_bg_id,
                               o.stars_amount, o.status_tag, o.telegram_user_id,
                               o.created_ms, o.paid_ms,
                               COALESCE(b.title_txt, '') AS bg_title
                        FROM banka_stars_orders o
                        LEFT JOIN banka_shop_backgrounds b ON b.bg_uid = o.target_bg_id
                        ORDER BY o.order_uid DESC
                        LIMIT 150;
                        """
                    )
                    rows = cur.fetchall()
            out = []
            for o in rows:
                summary, _ = describe_order(o)
                out.append(
                    {
                        "order_uid": int(o["order_uid"]),
                        "pay_code": str(o["pay_code"]),
                        "buyer_login": str(o.get("buyer_login") or ""),
                        "telegram_user_id": int(o.get("telegram_user_id") or 0),
                        "stars_amount": int(o["stars_amount"]),
                        "status_tag": str(o["status_tag"]),
                        "item_summary": summary,
                        "created_ms": int(o["created_ms"]),
                        "paid_ms": int(o["paid_ms"]) if o["paid_ms"] else None,
                    }
                )
            self._send_json(200, {"orders": out})
            return

        if path == "/api/messages/history":
            user = self._current_web_user()
            if not user or not (has_perm(user, "send_dm") or has_perm(user, "send_broadcast")):
                self._require_perm("send_dm")
                return
            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT * FROM banka_bot_messages_log ORDER BY log_uid DESC LIMIT 80;"
                    )
                    logs = cur.fetchall()
            self._send_json(200, {"logs": logs})
            return

        if path == "/api/admins":
            user = self._require_perm(None)
            if not user:
                return
            if user["role"] != ROLE_SUPER_ADMIN:
                self._send_json(403, {"error": "Только Супер-Администратор управляет модераторами"})
                return
            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM banka_bot_web_admins ORDER BY web_uid ASC;")
                    accounts = [serialize_admin(r) for r in cur.fetchall()]
            self._send_json(200, {"accounts": accounts})
            return

        self._send_json(404, {"error": "Не найдено"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path.rstrip("/")
        body = self._read_json()

        if path == "/api/bot-gram/check":
            try:
                oid = int(body.get("order_id") or 0)
            except Exception:
                oid = 0
            sig = str(body.get("sig") or "").strip()
            if not verify_gram_order_sig(oid, sig):
                self._send_json(403, {"error": "Неверная подпись заказа"})
                return
            paid, ord_row, msg_txt = verify_and_fulfill_gram_order(oid)
            if paid and ord_row:
                tg_target = int(ord_row.get("buyer_tg_uid") or 0)
                if tg_target > 0:
                    try:
                        bot.send_message(
                            tg_target,
                            f"✅ <b>Оплата GRAM подтверждена!</b>\n{html.escape(describe_gram_order(ord_row))}\n"
                            f"Аккаунт GDZgo: <code>@{html.escape(str(ord_row.get('buyer_login') or ''))}</code>",
                            parse_mode="HTML",
                        )
                    except Exception:
                        pass
            self._send_json(200, {"ok": True, "paid": paid, "message": msg_txt})
            return

        if path == "/api/bot-gram/sandbox":
            try:
                oid = int(body.get("order_id") or 0)
            except Exception:
                oid = 0
            sig = str(body.get("sig") or "").strip()
            if not verify_gram_order_sig(oid, sig):
                self._send_json(403, {"error": "Неверная подпись заказа"})
                return
            paid, ord_row, msg_txt = sandbox_pay_gram_order(oid)
            if paid and ord_row:
                tg_target = int(ord_row.get("buyer_tg_uid") or 0)
                if tg_target > 0:
                    try:
                        bot.send_message(
                            tg_target,
                            f"✅ <b>Sandbox-оплата GRAM выполнена!</b>\n{html.escape(describe_gram_order(ord_row))}\n"
                            f"Аккаунт GDZgo: <code>@{html.escape(str(ord_row.get('buyer_login') or ''))}</code>",
                            parse_mode="HTML",
                        )
                    except Exception:
                        pass
            self._send_json(200, {"ok": True, "paid": paid, "message": msg_txt})
            return

        if path == "/api/auth/register":
            login = str(body.get("login") or "").strip().lower()
            password = str(body.get("password") or "")
            display_name = str(body.get("display_name") or "").strip()[:120] or login
            if len(login) < 3 or len(login) > 64:
                self._send_json(400, {"error": "Логин должен быть от 3 до 64 символов"})
                return
            if len(password) < 6:
                self._send_json(400, {"error": "Пароль должен содержать минимум 6 символов"})
                return
            salt_hex, pwd_hash = hash_password(password)
            ts = now_ms()
            raw_token = secrets.token_urlsafe(32)
            thash = hash_token(raw_token)
            try:
                with db_connect() as conn:
                    with conn.transaction():
                        with conn.cursor() as cur:
                            cur.execute("LOCK TABLE banka_bot_web_admins IN EXCLUSIVE MODE;")
                            cur.execute("SELECT COUNT(*) AS cnt FROM banka_bot_web_admins;")
                            cnt = int((cur.fetchone() or {}).get("cnt") or 0)
                            is_first = cnt == 0
                            role = ROLE_SUPER_ADMIN if is_first else ROLE_USER
                            perms_json = json.dumps({k: True for k in ALL_PERMISSIONS}) if is_first else "{}"
                            cur.execute(
                                """
                                INSERT INTO banka_bot_web_admins (
                                    login, display_name, pwd_salt, pwd_hash, role, perms_json, created_ms, last_login_ms
                                )
                                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                                RETURNING *;
                                """,
                                (login, display_name, salt_hex, pwd_hash, role, perms_json, ts, ts),
                            )
                            new_user = cur.fetchone()
                            cur.execute(
                                """
                                INSERT INTO banka_bot_web_sessions (token_hash, web_uid, created_ms, expires_ms)
                                VALUES (%s, %s, %s, %s);
                                """,
                                (thash, new_user["web_uid"], ts, ts + 7 * 86_400_000),
                            )
                self._send_json(200, {"token": raw_token, "user": serialize_admin(new_user)})
            except psycopg.errors.UniqueViolation:
                self._send_json(409, {"error": "Такой логин уже занят"})
            except Exception as e:
                self._send_json(500, {"error": f"Ошибка регистрации: {e}"})
            return

        if path == "/api/auth/login":
            login = str(body.get("login") or "").strip().lower()
            password = str(body.get("password") or "")
            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM banka_bot_web_admins WHERE login = %s LIMIT 1;", (login,))
                    row = cur.fetchone()
                    if not row or not verify_password(password, row["pwd_salt"], row["pwd_hash"]):
                        self._send_json(401, {"error": "Неверный логин или пароль"})
                        return
                    ts = now_ms()
                    raw_token = secrets.token_urlsafe(32)
                    thash = hash_token(raw_token)
                    cur.execute(
                        "UPDATE banka_bot_web_admins SET last_login_ms = %s WHERE web_uid = %s;",
                        (ts, row["web_uid"]),
                    )
                    cur.execute(
                        """
                        INSERT INTO banka_bot_web_sessions (token_hash, web_uid, created_ms, expires_ms)
                        VALUES (%s, %s, %s, %s);
                        """,
                        (thash, row["web_uid"], ts, ts + 7 * 86_400_000),
                    )
            self._send_json(200, {"token": raw_token, "user": serialize_admin(row)})
            return

        if path == "/api/auth/logout":
            auth = (self.headers.get("Authorization") or "").strip()
            if auth.lower().startswith("bearer "):
                thash = hash_token(auth[7:].strip())
                with db_connect() as conn:
                    with conn.cursor() as cur:
                        cur.execute("DELETE FROM banka_bot_web_sessions WHERE token_hash = %s;", (thash,))
            self._send_json(200, {"ok": True})
            return

        if path == "/api/orders/cancel":
            if not self._require_perm("manage_orders"):
                return
            try:
                order_uid = int(body.get("order_uid") or 0)
            except Exception:
                order_uid = 0
            if order_uid <= 0:
                self._send_json(400, {"error": "Некорректный ID заказа"})
                return
            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "UPDATE banka_stars_orders SET status_tag = 'CANCELLED' WHERE order_uid = %s AND status_tag = 'PENDING';",
                        (order_uid,),
                    )
            delete_uncleaned_invoices_for_order(order_uid)
            self._send_json(200, {"ok": True})
            return

        if path == "/api/messages/dm":
            user = self._require_perm("send_dm")
            if not user:
                return
            try:
                tg_id = int(body.get("tg_user_id") or 0)
            except Exception:
                tg_id = 0
            text = str(body.get("text") or "").strip()
            if tg_id == 0 or not text:
                self._send_json(400, {"error": "Укажите Telegram ID и текст сообщения"})
                return
            try:
                bot.send_message(tg_id, text[:4000])
            except Exception as e:
                self._send_json(400, {"error": f"Не удалось доставить в Telegram: {e}"})
                return
            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO banka_bot_messages_log (
                            sender_web_uid, sender_login, kind, target_tg_user_id,
                            message_text, sent_count, failed_count, created_ms
                        )
                        VALUES (%s, %s, 'DM', %s, %s, 1, 0, %s);
                        """,
                        (user["web_uid"], user["login"], tg_id, text[:4000], now_ms()),
                    )
            self._send_json(200, {"message": f"Сообщение отправлено пользователю {tg_id}."})
            return

        if path == "/api/messages/broadcast":
            user = self._require_perm("send_broadcast")
            if not user:
                return
            text = str(body.get("text") or "").strip()
            if not text:
                self._send_json(400, {"error": "Введите текст рассылки"})
                return
            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT tg_user_id FROM banka_bot_users ORDER BY last_seen_ms DESC;")
                    targets = [int(r["tg_user_id"]) for r in cur.fetchall()]
            sent = 0
            failed = 0
            for tid in targets:
                try:
                    bot.send_message(tid, text[:4000])
                    sent += 1
                except Exception:
                    failed += 1
                time.sleep(0.05)
            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO banka_bot_messages_log (
                            sender_web_uid, sender_login, kind, target_tg_user_id,
                            message_text, sent_count, failed_count, created_ms
                        )
                        VALUES (%s, %s, 'BROADCAST', 0, %s, %s, %s, %s);
                        """,
                        (user["web_uid"], user["login"], text[:4000], sent, failed, now_ms()),
                    )
            self._send_json(200, {"sent": sent, "failed": failed})
            return

        if path == "/api/admins/role":
            user = self._require_perm(None)
            if not user:
                return
            if user["role"] != ROLE_SUPER_ADMIN:
                self._send_json(403, {"error": "Только Супер-Администратор может менять роли"})
                return
            try:
                target_uid = int(body.get("web_uid") or 0)
            except Exception:
                target_uid = 0
            new_role = str(body.get("role") or ROLE_USER).upper()
            if new_role not in (ROLE_USER, ROLE_MODERATOR):
                self._send_json(400, {"error": "Допустимы только роли USER и MODERATOR"})
                return
            if target_uid == user["web_uid"]:
                self._send_json(400, {"error": "Нельзя изменить собственную роль Супер-Администратора"})
                return
            perms = safe_json_dict(body.get("permissions")) if new_role == ROLE_MODERATOR else {}
            with db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT role FROM banka_bot_web_admins WHERE web_uid = %s;", (target_uid,))
                    target = cur.fetchone()
                    if not target:
                        self._send_json(404, {"error": "Аккаунт не найден"})
                        return
                    if target["role"] == ROLE_SUPER_ADMIN:
                        self._send_json(400, {"error": "Нельзя менять роль Супер-Администратора"})
                        return
                    cur.execute(
                        "UPDATE banka_bot_web_admins SET role = %s, perms_json = %s WHERE web_uid = %s;",
                        (new_role, json.dumps(perms), target_uid),
                    )
            self._send_json(200, {"ok": True})
            return

        self._send_json(404, {"error": "Не найдено"})


def start_web_server() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", PORT), PortalHandler)
    server.serve_forever()


if __name__ == "__main__":
    init_bot_tables()
    threading.Thread(target=cancelled_invoice_watcher, daemon=True).start()
    threading.Thread(target=login_alerts_worker, daemon=True).start()
    threading.Thread(target=realtime_notifications_worker, daemon=True).start()
    threading.Thread(target=start_web_server, daemon=True).start()
    while True:
        try:
            bot.infinity_polling(timeout=30, long_polling_timeout=25, skip_pending=False)
        except Exception as err:
            print(f"Polling error: {err}")
            time.sleep(3)
