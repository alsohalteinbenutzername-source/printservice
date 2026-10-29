import base64
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from math import isfinite
from pathlib import Path
from time import time
from security import normalize_octoprint_url


PASSWORD_ITERATIONS = 600_000
PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 1024
USERNAME_PATTERN = re.compile(r"[a-zA-Z0-9._-]{3,32}")
_DUMMY_SALT = b"print-service-login-check"
_DUMMY_HASH = bytes(32)
MAX_SCHEDULED_FILE_SIZE = 64 * 1024 * 1024
MAX_PENDING_SCHEDULES_PER_USER = 10
MAX_SCHEDULED_UPLOAD_STORAGE = 1024 * 1024 * 1024


@dataclass(frozen=True)
class ScheduledPrint:
    id: str
    username: str
    printer_name: str
    location: str
    filename: str
    scheduled_at: float
    status: str
    error: str | None
    content: bytes | None = None


@dataclass(frozen=True)
class PrintHistoryRecord:
    id: str
    printer_name: str
    action: str
    status: str
    created_at: float
    detail: str | None


def _database_path() -> Path:
    data_directory = Path(
        os.environ.get("APP_DATA_DIR")
        or os.environ.get("APPDATA")
        or Path.home()
    )
    return data_directory / "Print-service" / "accounts.sqlite3"


def _connect() -> sqlite3.Connection:
    return sqlite3.connect(_database_path(), timeout=10)


def initialize_auth_storage() -> str:
    database_path = _database_path()
    database_path.parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        database_path.parent.chmod(0o700)

    with closing(sqlite3.connect(database_path, timeout=10)) as connection:
        with connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS accounts (
                    username TEXT PRIMARY KEY,
                    password_hash TEXT NOT NULL
                )
            """)
            connection.execute("""
                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
            """)
            connection.execute("""
                CREATE TABLE IF NOT EXISTS printers (
                    username TEXT NOT NULL,
                    name TEXT NOT NULL,
                    base_url TEXT NOT NULL,
                    api_key TEXT NOT NULL,
                    test_mode INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (username, name)
                )
            """)
            connection.execute("""
                CREATE TABLE IF NOT EXISTS scheduled_prints (
                    id TEXT PRIMARY KEY,
                    username TEXT NOT NULL,
                    printer_name TEXT NOT NULL,
                    location TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    content BLOB,
                    scheduled_at REAL NOT NULL,
                    status TEXT NOT NULL,
                    error TEXT,
                    created_at REAL NOT NULL
                )
            """)
            connection.execute("""
                CREATE INDEX IF NOT EXISTS scheduled_prints_due
                ON scheduled_prints (status, scheduled_at)
            """)
            connection.execute("""
                CREATE TABLE IF NOT EXISTS print_history (
                    id TEXT PRIMARY KEY,
                    username TEXT NOT NULL,
                    printer_name TEXT NOT NULL,
                    action TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    detail TEXT
                )
            """)
            connection.execute("""
                CREATE INDEX IF NOT EXISTS print_history_recent
                ON print_history (username, created_at DESC)
            """)
            connection.execute(
                """
                INSERT OR IGNORE INTO app_settings (key, value)
                VALUES ('session_signing_secret', ?)
                """,
                (secrets.token_urlsafe(48),),
            )
            legacy_account = connection.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type = 'table' AND name = 'account'
                """
            ).fetchone()
            if legacy_account is not None:
                previous_account = connection.execute(
                    "SELECT username, password_hash FROM account WHERE id = 1"
                ).fetchone()
                if previous_account is not None:
                    connection.execute(
                        """
                        INSERT OR IGNORE INTO accounts (username, password_hash)
                        VALUES (?, ?)
                        """,
                        previous_account,
                    )
            row = connection.execute(
                "SELECT value FROM app_settings WHERE key = 'session_signing_secret'"
            ).fetchone()

    if row is None:
        raise RuntimeError("Could not initialize the login session secret.")
    if os.name != "nt":
        database_path.chmod(0o600)
    return str(row[0])


def account_exists() -> bool:
    with closing(_connect()) as connection:
        row = connection.execute(
            "SELECT 1 FROM accounts LIMIT 1"
        ).fetchone()
    return row is not None


def get_printers(username: str) -> list[tuple[str, str, str, bool]]:
    with closing(_connect()) as connection:
        rows = connection.execute(
            """
            SELECT name, base_url, api_key, test_mode
            FROM printers
            WHERE username = ?
            ORDER BY name
            """,
            (username,),
        ).fetchall()
    return [
        (str(name), str(base_url), str(api_key), bool(test_mode))
        for name, base_url, api_key, test_mode in rows
    ]


def save_printer(
    username: str,
    name: str,
    base_url: str,
    api_key: str,
    test_mode: bool = False,
) -> bool:
    if not test_mode:
        base_url = normalize_octoprint_url(base_url)
        if not api_key.strip():
            raise ValueError("OctoPrint API key is required.")
    with closing(_connect()) as connection, connection:
        cursor = connection.execute(
            """
            INSERT INTO printers
                (username, name, base_url, api_key, test_mode)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(username, name) DO UPDATE SET
                base_url = excluded.base_url,
                api_key = excluded.api_key,
                test_mode = excluded.test_mode
            """,
            (username, name, base_url, api_key, int(test_mode)),
        )
    return cursor.rowcount == 1


def delete_printer(username: str, name: str) -> bool:
    with closing(_connect()) as connection, connection:
        connection.execute(
            """
            UPDATE scheduled_prints
            SET status = 'cancelled', content = NULL,
                error = 'Printer was removed.'
            WHERE username = ? AND printer_name = ? AND status = 'pending'
            """,
            (username, name),
        )
        cursor = connection.execute(
            "DELETE FROM printers WHERE username = ? AND name = ?",
            (username, name),
        )
    return cursor.rowcount == 1


def create_scheduled_print(
    username: str,
    printer_name: str,
    location: str,
    filename: str,
    content: bytes,
    scheduled_at: float,
) -> str:
    normalized_location = location.strip().lower()
    if normalized_location not in {"local", "sdcard"}:
        raise ValueError("File location must be 'local' or 'sdcard'.")
    if (
        not filename.strip()
        or "/" in filename
        or "\\" in filename
        or not filename.casefold().endswith((".gcode.gz", ".gcode", ".gco", ".g"))
        or not content
        or len(content) > MAX_SCHEDULED_FILE_SIZE
    ):
        raise ValueError("Choose a valid printer file no larger than 64 MiB.")
    if (
        not isfinite(scheduled_at)
        or scheduled_at <= time()
    ):
        raise ValueError("Choose a print time in the future.")

    schedule_id = secrets.token_urlsafe(18)
    with closing(_connect()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        pending_count = connection.execute(
            """
            SELECT COUNT(*) FROM scheduled_prints
            WHERE username = ? AND status = 'pending'
            """,
            (username,),
        ).fetchone()[0]
        if pending_count >= MAX_PENDING_SCHEDULES_PER_USER:
            raise ValueError(
                f"You can have up to {MAX_PENDING_SCHEDULES_PER_USER} "
                "pending scheduled prints."
            )
        printer = connection.execute(
            """
            SELECT 1 FROM printers
            WHERE username = ? AND name = ? AND test_mode = 0
            """,
            (username, printer_name),
        ).fetchone()
        if printer is None:
            raise ValueError("Select one of your saved, non-test printers.")
        storage_used = connection.execute(
            """
            SELECT COALESCE(SUM(length(content)), 0)
            FROM scheduled_prints
            WHERE content IS NOT NULL
            """
        ).fetchone()[0]
        if storage_used + len(content) > MAX_SCHEDULED_UPLOAD_STORAGE:
            raise ValueError(
                "Scheduled print uploads are temporarily at the server's "
                "1 GiB storage limit. Try again after a scheduled job completes."
            )
        connection.execute(
            """
            INSERT INTO scheduled_prints (
                id, username, printer_name, location, filename, content,
                scheduled_at, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
            """,
            (
                schedule_id,
                username,
                printer_name,
                normalized_location,
                filename,
                sqlite3.Binary(content),
                scheduled_at,
                time(),
            ),
        )
    return schedule_id


def get_scheduled_prints(username: str) -> list[ScheduledPrint]:
    with closing(_connect()) as connection:
        rows = connection.execute(
            """
            SELECT id, printer_name, location, filename, scheduled_at,
                   status, error
            FROM scheduled_prints
            WHERE username = ?
            ORDER BY
                CASE status WHEN 'pending' THEN 0 WHEN 'running' THEN 1 ELSE 2 END,
                scheduled_at
            """,
            (username,),
        ).fetchall()
    return [
        ScheduledPrint(
            id=str(row[0]),
            username=username,
            printer_name=str(row[1]),
            location=str(row[2]),
            filename=str(row[3]),
            scheduled_at=float(row[4]),
            status=str(row[5]),
            error=str(row[6]) if row[6] is not None else None,
        )
        for row in rows
    ]


def record_print_history(
    username: str,
    printer_name: str,
    action: str,
    status: str,
    detail: str | None = None,
) -> None:
    history_id = secrets.token_urlsafe(18)
    with closing(_connect()) as connection, connection:
        connection.execute(
            """
            INSERT INTO print_history
                (id, username, printer_name, action, status, created_at, detail)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                history_id,
                username,
                printer_name,
                action[:200],
                status[:32],
                time(),
                detail[:1000] if detail else None,
            ),
        )


def get_print_history(username: str, limit: int = 50) -> list[PrintHistoryRecord]:
    with closing(_connect()) as connection:
        rows = connection.execute(
            """
            SELECT id, printer_name, action, status, created_at, detail
            FROM print_history
            WHERE username = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (username, max(1, min(limit, 200))),
        ).fetchall()
    return [
        PrintHistoryRecord(
            id=str(row[0]),
            printer_name=str(row[1]),
            action=str(row[2]),
            status=str(row[3]),
            created_at=float(row[4]),
            detail=str(row[5]) if row[5] is not None else None,
        )
        for row in rows
    ]


def cancel_scheduled_print(username: str, schedule_id: str) -> bool:
    with closing(_connect()) as connection, connection:
        cursor = connection.execute(
            """
            UPDATE scheduled_prints
            SET status = 'cancelled', content = NULL
            WHERE id = ? AND username = ? AND status = 'pending'
            """,
            (schedule_id, username),
        )
    return cursor.rowcount == 1


def mark_interrupted_scheduled_prints() -> int:
    with closing(_connect()) as connection, connection:
        cursor = connection.execute(
            """
            UPDATE scheduled_prints
            SET status = 'failed',
                content = NULL,
                error = ?
            WHERE status = 'running'
            """,
            (
                "App restarted while this print was starting. "
                "Check the printer before scheduling it again.",
            ),
        )
        connection.execute(
            """
            UPDATE print_history SET status = 'Failed', detail = ?
            WHERE status = 'Running'
              AND id IN (
                  SELECT id FROM scheduled_prints WHERE status = 'failed'
              )
            """,
            (
                "App restarted while this print was starting. "
                "Check the printer before scheduling it again.",
            ),
        )
    return cursor.rowcount


def claim_due_scheduled_print(now: float | None = None) -> ScheduledPrint | None:
    current_time = time() if now is None else now
    missed_before = current_time - 300
    with closing(_connect()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            """
            INSERT OR IGNORE INTO print_history
                (id, username, printer_name, action, status, created_at, detail)
            SELECT id, username, printer_name, 'Scheduled print: ' || filename,
                   'Missed', ?, 'The app was unavailable at the scheduled time.'
            FROM scheduled_prints
            WHERE status = 'pending' AND scheduled_at < ?
            """,
            (time(), missed_before),
        )
        connection.execute(
            """
            UPDATE scheduled_prints
            SET status = 'missed', content = NULL,
                error = 'The app was unavailable at the scheduled time.'
            WHERE status = 'pending' AND scheduled_at < ?
            """,
            (missed_before,),
        )
        row = connection.execute(
            """
            SELECT id, username, printer_name, location, filename, scheduled_at,
                   status, error, content
            FROM scheduled_prints
            WHERE status = 'pending' AND scheduled_at <= ?
            ORDER BY scheduled_at
            LIMIT 1
            """,
            (current_time,),
        ).fetchone()
        if row is None:
            return None
        cursor = connection.execute(
            """
            UPDATE scheduled_prints SET status = 'running'
            WHERE id = ? AND status = 'pending'
            """,
            (row[0],),
        )
        if cursor.rowcount != 1:
            return None
        connection.execute(
            """
            INSERT INTO print_history
                (id, username, printer_name, action, status, created_at)
            VALUES (?, ?, ?, ?, 'Running', ?)
            """,
            (
                str(row[0]),
                str(row[1]),
                str(row[2]),
                f"Scheduled print: {row[4]}",
                current_time,
            ),
        )
    return ScheduledPrint(
        id=str(row[0]),
        username=str(row[1]),
        printer_name=str(row[2]),
        location=str(row[3]),
        filename=str(row[4]),
        scheduled_at=float(row[5]),
        status="running",
        error=None,
        content=bytes(row[8]),
    )


def finish_scheduled_print(
    schedule_id: str,
    *,
    succeeded: bool,
    error: str | None = None,
) -> bool:
    status = "completed" if succeeded else "failed"
    with closing(_connect()) as connection, connection:
        cursor = connection.execute(
            """
            UPDATE scheduled_prints
            SET status = ?, content = NULL, error = ?
            WHERE id = ? AND status = 'running'
            """,
            (status, error[:1000] if error else None, schedule_id),
        )
        if cursor.rowcount == 1:
            connection.execute(
                """
                UPDATE print_history
                SET status = ?, detail = ?
                WHERE id = ?
                """,
                (status.title(), error[:1000] if error else None, schedule_id),
            )
    return cursor.rowcount == 1


def _hash_password(password: str, salt: bytes | None = None) -> str:
    password_salt = salt or secrets.token_bytes(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        password_salt,
        PASSWORD_ITERATIONS,
    )
    return "$".join(
        (
            "pbkdf2_sha256",
            str(PASSWORD_ITERATIONS),
            base64.urlsafe_b64encode(password_salt).decode("ascii"),
            base64.urlsafe_b64encode(password_hash).decode("ascii"),
        )
    )


def create_account(username: str, password: str) -> bool:
    normalized_username = username.strip().casefold()
    if not USERNAME_PATTERN.fullmatch(normalized_username):
        raise ValueError(
            "Choose a username with 3-32 letters, numbers, dots, dashes, or underscores."
        )
    if not PASSWORD_MIN_LENGTH <= len(password) <= PASSWORD_MAX_LENGTH:
        raise ValueError(
            f"Choose a password between {PASSWORD_MIN_LENGTH} and "
            f"{PASSWORD_MAX_LENGTH} characters long."
        )

    password_hash = _hash_password(password)
    with closing(_connect()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        if connection.execute(
            "SELECT 1 FROM accounts WHERE username = ?",
            (normalized_username,),
        ).fetchone():
            return False
        connection.execute(
            """
            INSERT INTO accounts (username, password_hash)
            VALUES (?, ?)
            """,
            (normalized_username, password_hash),
        )
    return True


def verify_account(username: str, password: str) -> bool:
    normalized_username = username.strip().casefold()
    with closing(_connect()) as connection:
        row = connection.execute(
            "SELECT password_hash FROM accounts WHERE username = ?",
            (normalized_username,),
        ).fetchone()

    if row is None:
        _verify_password_hash(password, None)
        return False
    return _verify_password_hash(password, row[0])


def _verify_password_hash(password: str, encoded_hash: str | None) -> bool:
    if encoded_hash is None:
        password_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            _DUMMY_SALT,
            PASSWORD_ITERATIONS,
        )
        hmac.compare_digest(password_hash, _DUMMY_HASH)
        return False

    algorithm, iterations, salt, expected_hash = encoded_hash.split("$")
    if algorithm != "pbkdf2_sha256":
        raise ValueError("Unsupported password hash algorithm.")
    actual_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        base64.urlsafe_b64decode(salt.encode("ascii")),
        int(iterations),
    )
    return hmac.compare_digest(
        actual_hash,
        base64.urlsafe_b64decode(expected_hash.encode("ascii")),
    )
