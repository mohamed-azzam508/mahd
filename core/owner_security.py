"""Owner authentication hardening for Mahd.

- Optional TOTP second factor (RFC 6238, stdlib hmac/hashlib/base64 only),
  enabled by MAHD_OWNER_TOTP_SECRET (base32). When unset, behaviour is
  exactly as before: owner key only.
- Owner key rotation: MAHD_API_KEY (current) and MAHD_API_KEY_NEXT (next)
  are both accepted during transition; removing the old one revokes it.
  Which slot was used is audited, never the key value.
- Persistent lockout after repeated failed owner authentication, stored
  in the DB so restarts do not reset it. Agents are never locked out by
  this: it only guards owner routes.
"""
import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
from datetime import datetime, timezone


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def _env_int(name, default):
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def ensure_schema(conn):
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS owner_auth_state(id INTEGER PRIMARY KEY CHECK(id=1),
      failed_count INTEGER DEFAULT 0, window_start_epoch REAL DEFAULT 0,
      locked_until_epoch REAL DEFAULT 0, last_failure_at TEXT, updated_at TEXT);
    CREATE TABLE IF NOT EXISTS totp_used_steps(step INTEGER PRIMARY KEY,
      used_at TEXT);
    INSERT OR IGNORE INTO owner_auth_state(id) VALUES(1);
    """)
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(backups)").fetchall()}
    for col, ddl in (("encrypted", "INTEGER DEFAULT 0"), ("plaintext_sha256", "TEXT")):
        if cols and col not in cols:
            conn.execute(f"ALTER TABLE backups ADD COLUMN {col} {ddl}")


# ---------- owner keys (rotation) ----------
def owner_keys():
    """[(slot, value)] for configured owner keys; values never logged."""
    keys = []
    current = os.getenv("MAHD_API_KEY", "")
    nxt = os.getenv("MAHD_API_KEY_NEXT", "")
    if current:
        keys.append(("current", current))
    if nxt:
        keys.append(("next", nxt))
    return keys


def match_owner_key(key):
    """Return 'current'/'next' slot if key matches, else None.

    Both slots are always compared (constant-time per comparison) so the
    response time does not reveal which slot matched.
    """
    if not key:
        return None
    matched = None
    for slot, value in owner_keys():
        if secrets.compare_digest(key, value):
            matched = slot
    return matched


# ---------- TOTP (RFC 6238) ----------
def totp_secret():
    return os.getenv("MAHD_OWNER_TOTP_SECRET", "").strip()


def _decode_secret(secret):
    cleaned = secret.replace(" ", "").replace("-", "").upper()
    cleaned += "=" * (-len(cleaned) % 8)
    return base64.b32decode(cleaned)  # raises on invalid base32


def hotp(secret_bytes, counter, digits=6):
    digest = hmac.new(secret_bytes, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def totp_at(secret, epoch=None, digits=None, period=None):
    digits = digits or _env_int("MAHD_TOTP_DIGITS", 6)
    period = period or _env_int("MAHD_TOTP_PERIOD_SECONDS", 30)
    epoch = time.time() if epoch is None else epoch
    return hotp(_decode_secret(secret), int(epoch // period), digits)


def verify_totp(conn, code):
    """Verify X-Owner-TOTP against MAHD_OWNER_TOTP_SECRET.

    Returns (ok, reason). Accepts the current step and +/-1 step for clock
    skew, but each step's code may be used only once (replay protection):
    a code that already authorised one sensitive operation is refused.
    """
    secret = totp_secret()
    if not secret:
        return True, "totp_not_configured"
    if not code or not str(code).strip().isdigit():
        return False, "totp_missing_or_malformed"
    code = str(code).strip()
    digits = _env_int("MAHD_TOTP_DIGITS", 6)
    period = _env_int("MAHD_TOTP_PERIOD_SECONDS", 30)
    if len(code) != digits:
        return False, "totp_malformed"
    try:
        secret_bytes = _decode_secret(secret)
    except Exception:
        return False, "totp_secret_misconfigured"
    ensure_schema(conn)
    current_step = int(time.time() // period)
    conn.execute("DELETE FROM totp_used_steps WHERE step<?", (current_step - 2,))
    for step in (current_step, current_step - 1, current_step + 1):
        if secrets.compare_digest(code, hotp(secret_bytes, step, digits)):
            used = conn.execute("SELECT step FROM totp_used_steps WHERE step=?",
                                (step,)).fetchone()
            if used:
                conn.commit()
                return False, "totp_replay"
            conn.execute("INSERT INTO totp_used_steps(step,used_at) VALUES(?,?)",
                         (step, now_iso()))
            conn.commit()
            return True, "totp_ok"
    conn.commit()
    return False, "totp_invalid"


# ---------- persistent lockout ----------
def lockout_config():
    return {
        "threshold": max(1, _env_int("MAHD_OWNER_LOCKOUT_THRESHOLD", 5)),
        "window_seconds": max(1, _env_int("MAHD_OWNER_LOCKOUT_WINDOW_SECONDS", 900)),
        "lock_seconds": max(1, _env_int("MAHD_OWNER_LOCKOUT_SECONDS", 900)),
    }


def lock_remaining_seconds(conn):
    ensure_schema(conn)
    row = conn.execute("SELECT locked_until_epoch FROM owner_auth_state WHERE id=1").fetchone()
    remaining = (row["locked_until_epoch"] or 0) - time.time()
    return max(0, int(remaining + 0.999)) if remaining > 0 else 0


def register_owner_failure(conn, detail):
    """Count a failed owner authentication; lock + alert at threshold.

    Returns dict with failed_count, locked, retry_after_seconds.
    The caller is responsible for the anomaly alert signal; this function
    only maintains the persistent counter/lock.
    """
    ensure_schema(conn)
    cfg = lockout_config()
    now_epoch = time.time()
    row = conn.execute("SELECT * FROM owner_auth_state WHERE id=1").fetchone()
    window_start = row["window_start_epoch"] or 0
    count = row["failed_count"] or 0
    if now_epoch - window_start > cfg["window_seconds"]:
        window_start, count = now_epoch, 0
    count += 1
    locked_until = row["locked_until_epoch"] or 0
    newly_locked = False
    if count >= cfg["threshold"] and locked_until <= now_epoch:
        locked_until = now_epoch + cfg["lock_seconds"]
        newly_locked = True
    conn.execute(
        """UPDATE owner_auth_state SET failed_count=?, window_start_epoch=?,
           locked_until_epoch=?, last_failure_at=?, updated_at=? WHERE id=1""",
        (count, window_start, locked_until, now_iso(), now_iso()))
    conn.execute("INSERT INTO audit_logs(actor,action,detail,created_at) VALUES(?,?,?,?)",
                 ("unknown", "owner_auth_failure",
                  f"{detail} failures={count}/{cfg['threshold']}"
                  + (" LOCKED" if newly_locked else ""), now_iso()))
    conn.commit()
    return {"failed_count": count, "threshold": cfg["threshold"],
            "locked": locked_until > now_epoch, "newly_locked": newly_locked,
            "retry_after_seconds": max(0, int(locked_until - now_epoch + 0.999))
            if locked_until > now_epoch else 0}


def register_owner_success(conn):
    ensure_schema(conn)
    row = conn.execute("SELECT failed_count FROM owner_auth_state WHERE id=1").fetchone()
    if row and (row["failed_count"] or 0):
        conn.execute(
            """UPDATE owner_auth_state SET failed_count=0, window_start_epoch=0,
               locked_until_epoch=0, updated_at=? WHERE id=1""", (now_iso(),))
        conn.commit()
