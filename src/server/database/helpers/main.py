from __future__ import annotations

import hashlib
import logging
import os
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterator, List, NamedTuple, Optional, Sequence, Union

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

__all__ = [
    "MAX_FRAME_DATA_BYTES",
    "Argon2Params",
    "EmailDatabase",
    "EmailMetadata",
    "NewEmail",
    "mailbox_id_for",
    "EmailDBError",
    "DuplicateClientError",
    "ClientNotFoundError",
    "AuthenticationError",
    "EmailNotFoundError",
    "EmailStateError",
    "ValidationError",
    "FrameTooLargeError",
]

log = logging.getLogger(__name__)

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

#: Maximum payload of one transport frame (fixed by the wire protocol).
MAX_FRAME_DATA_BYTES: int = 0xFFFFFF - 16  # 16,777,199

MAILBOX_ID_BYTES = 32  # SHA3-256 digest size
SALT_BYTES = 16  # 128-bit random salt (RFC 9106 recommendation)

# Sanity limits for *metadata* only. There is deliberately no body limit.
MAX_EMAIL_ID_BYTES = 2 ** 8 - 1
MAX_PASSWORD_BYTES = 2 ** 8 - 1
MAX_FROM_BYTES = 2 ** 8 - 1
MAX_SUBJECT_BYTES = 2 ** 16 - 1
MAX_LIST_LIMIT = 1000

SCHEMA_VERSION = 1
DEFAULT_PAGE_SIZE = 16384

_INVALID_CREDENTIALS = "invalid credentials"
_SYNCHRONOUS_MODES = ("OFF", "NORMAL", "FULL", "EXTRA")

BytesLike = Union[bytes, bytearray, memoryview]

# --------------------------------------------------------------------------
# Exceptions
# --------------------------------------------------------------------------
# ``str(exc)`` of every exception below is safe to show to a network client.
# Internal details (SQL text, sqlite messages) live only in ``__cause__`` and
# in the server log.


class EmailDBError(Exception):
    """Base class for every error raised by this module."""


class ValidationError(EmailDBError):
    """A public-method argument was malformed."""


class FrameTooLargeError(ValidationError):
    """A frame exceeded ``MAX_FRAME_DATA_BYTES``."""


class DuplicateClientError(EmailDBError):
    """A client with this email_id is already registered."""


class ClientNotFoundError(EmailDBError):
    """The client (or its mailbox) does not exist."""


class AuthenticationError(EmailDBError):
    """Credentials were rejected. Deliberately gives no further detail."""


class EmailNotFoundError(EmailDBError):
    """The email does not exist."""


class EmailStateError(EmailDBError):
    """The operation is not allowed in the email's current state."""


# --------------------------------------------------------------------------
# Argon2id configuration
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Argon2Params:
    """Argon2id cost parameters (defaults: RFC 9106 "second recommended").

    iterations   passes over memory (``t``)
    memory_cost  memory in KiB (``m``); 65536 KiB = 64 MiB
    lanes        degree of parallelism (``p``)
    hash_length  derived hash length in bytes
    """

    iterations: int = 3
    memory_cost: int = 65536
    lanes: int = 4
    hash_length: int = 32

    def __post_init__(self) -> None:
        for name in ("iterations", "memory_cost", "lanes", "hash_length"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool):
                raise ValidationError(f"{name} must be an integer")
        if self.iterations < 1:
            raise ValidationError("iterations must be >= 1")
        if self.lanes < 1:
            raise ValidationError("lanes must be >= 1")
        if self.memory_cost < 8 * self.lanes:
            raise ValidationError("memory_cost must be >= 8 * lanes (KiB)")
        if self.hash_length < 4:
            raise ValidationError("hash_length must be >= 4")


def _argon2(salt: bytes, p: Argon2Params) -> Argon2id:
    # Argon2id objects are single-use, so build a fresh one per operation.
    return Argon2id(
        salt=salt,
        length=p.hash_length,
        iterations=p.iterations,
        lanes=p.lanes,
        memory_cost=p.memory_cost,
    )


# --------------------------------------------------------------------------
# Schema (fresh database only; there is no migration logic)
# --------------------------------------------------------------------------

_SCHEMA_SQL = f"""
BEGIN IMMEDIATE;

CREATE TABLE IF NOT EXISTS clients (
    email_id          BLOB    NOT NULL PRIMARY KEY
        CHECK (typeof(email_id) = 'blob'
               AND length(email_id) BETWEEN 1 AND {MAX_EMAIL_ID_BYTES}),
    password_hash     BLOB    NOT NULL
        CHECK (typeof(password_hash) = 'blob' AND length(password_hash) >= 4),
    password_salt     BLOB    NOT NULL
        CHECK (typeof(password_salt) = 'blob' AND length(password_salt) >= 8),
    argon_iterations  INTEGER NOT NULL CHECK (argon_iterations  >= 1),
    argon_memory_cost INTEGER NOT NULL CHECK (argon_memory_cost >= 8),
    argon_lanes       INTEGER NOT NULL CHECK (argon_lanes       >= 1),
    argon_hash_length INTEGER NOT NULL CHECK (argon_hash_length >= 4),
    created_at        TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS mailbox (
    mailbox_id    BLOB    NOT NULL PRIMARY KEY
        CHECK (typeof(mailbox_id) = 'blob'
               AND length(mailbox_id) = {MAILBOX_ID_BYTES}),
    email_id      BLOB    NOT NULL UNIQUE
        REFERENCES clients (email_id) ON DELETE CASCADE,
    next_sequence INTEGER NOT NULL DEFAULT 1 CHECK (next_sequence >= 1),
    created_at    TEXT    NOT NULL
);

-- AUTOINCREMENT: rowids are never reused, so a stale email_rowid held by a
-- caller can never silently point at a different email.
CREATE TABLE IF NOT EXISTS emails (
    email_rowid      INTEGER PRIMARY KEY AUTOINCREMENT,
    mailbox_id       BLOB    NOT NULL
        REFERENCES mailbox (mailbox_id) ON DELETE CASCADE,
    sequence         INTEGER NOT NULL CHECK (sequence >= 1),
    from_bytes       BLOB    NOT NULL CHECK (typeof(from_bytes) = 'blob'),
    subject          BLOB    NOT NULL CHECK (typeof(subject)    = 'blob'),
    sent_at          TEXT    NOT NULL,
    completed        INTEGER NOT NULL DEFAULT 0 CHECK (completed IN (0, 1)),
    sent_to_receiver INTEGER NOT NULL DEFAULT 0
        CHECK (sent_to_receiver IN (0, 1)),
    CHECK (sent_to_receiver = 0 OR completed = 1)
);

-- Enforces per-mailbox uniqueness and serves (mailbox, sequence) lookups.
CREATE UNIQUE INDEX IF NOT EXISTS idx_emails_mailbox_sequence
    ON emails (mailbox_id, sequence);

-- Ordinary rowid table (not WITHOUT ROWID): frames are large BLOBs, and the
-- composite primary key gets its own small index, so frame payloads never
-- sit inside index pages.
CREATE TABLE IF NOT EXISTS email_frames (
    email_rowid INTEGER NOT NULL
        REFERENCES emails (email_rowid) ON DELETE CASCADE,
    frame_index INTEGER NOT NULL CHECK (frame_index >= 0),
    frame_data  BLOB    NOT NULL
        CHECK (typeof(frame_data) = 'blob'
               AND length(frame_data) <= {MAX_FRAME_DATA_BYTES}),
    PRIMARY KEY (email_rowid, frame_index)
);

PRAGMA user_version = {SCHEMA_VERSION};
COMMIT;
"""

_EMAIL_COLUMNS = (
    "email_rowid, mailbox_id, sequence, from_bytes, subject, sent_at, "
    "completed, sent_to_receiver"
)

# --------------------------------------------------------------------------
# Return types
# --------------------------------------------------------------------------


class NewEmail(NamedTuple):
    """Result of :meth:`EmailDatabase.create_email`."""

    email_rowid: int
    sequence: int


@dataclass(frozen=True)
class EmailMetadata:
    """Email metadata. Never contains frame payloads."""

    email_rowid: int
    mailbox_id: bytes
    sequence: int
    from_bytes: bytes
    subject: bytes
    sent_at: str  # UTC ISO-8601
    completed: bool  # all frames received and finalized
    sent_to_receiver: bool  # delivery confirmed by the caller

    @classmethod
    def _from_row(cls, row: Sequence[object]) -> "EmailMetadata":
        return cls(
            email_rowid=row[0],  # type: ignore[arg-type]
            mailbox_id=row[1],  # type: ignore[arg-type]
            sequence=row[2],  # type: ignore[arg-type]
            from_bytes=row[3],  # type: ignore[arg-type]
            subject=row[4],  # type: ignore[arg-type]
            sent_at=row[5],  # type: ignore[arg-type]
            completed=bool(row[6]),
            sent_to_receiver=bool(row[7]),
        )


# --------------------------------------------------------------------------
# Validation helpers
# --------------------------------------------------------------------------


def _as_bytes(name: str, value: object, min_len: int, max_len: int) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValidationError(f"{name} must be bytes")
    data = bytes(value)
    if not min_len <= len(data) <= max_len:
        raise ValidationError(
            f"{name} must be between {min_len} and {max_len} bytes"
        )
    return data


def _as_int(name: str, value: object, minimum: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValidationError(f"{name} must be an integer")
    if value < minimum:
        raise ValidationError(f"{name} must be >= {minimum}")
    return value


def _password_bytes(value: object) -> bytes:
    if isinstance(value, str):
        value = value.encode("utf-8")
    return _as_bytes("password", value, 1, MAX_PASSWORD_BYTES)


def _frame_size(frame_data: object) -> int:
    """Return the payload size in bytes without copying the frame."""
    if isinstance(frame_data, bytes):
        return len(frame_data)
    if isinstance(frame_data, (bytearray, memoryview)):
        view = memoryview(frame_data)
        if not view.c_contiguous:
            raise ValidationError("frame_data must be contiguous")
        return view.nbytes
    raise ValidationError("frame_data must be bytes")


def _utc_iso(moment: Optional[datetime]) -> str:
    if moment is None:
        moment = datetime.now(timezone.utc)
    elif not isinstance(moment, datetime):
        raise ValidationError("sent_at must be a datetime or None")
    elif moment.tzinfo is None or moment.utcoffset() is None:
        raise ValidationError("sent_at must be timezone-aware")
    return moment.astimezone(timezone.utc).isoformat(timespec="microseconds")


def mailbox_id_for(email_id: BytesLike) -> bytes:
    """Mailbox ID = ``SHA3-256(email_id)`` (32 bytes). Pure; no DB access."""
    eid = _as_bytes("email_id", email_id, 1, MAX_EMAIL_ID_BYTES)
    return hashlib.sha3_256(eid).digest()


def _db_error(context: str, exc: sqlite3.Error) -> EmailDBError:
    """Log the real sqlite error server-side; return a sanitized exception."""
    log.error("%s failed: %s: %s", context, type(exc).__name__, exc)
    return EmailDBError(f"database error during {context}")


# --------------------------------------------------------------------------
# The database
# --------------------------------------------------------------------------


class EmailDatabase:
    """Synchronous, thread-safe SQLite storage for clients and emails.

    Run it from asyncio with ``asyncio.to_thread`` / ``run_in_executor`` if
    needed; this class itself knows nothing about event loops.
    """

    def __init__(
        self,
        path: Union[str, "os.PathLike[str]"],
        *,
        argon2_params: Optional[Argon2Params] = None,
        busy_timeout_ms: int = 5000,
        synchronous: str = "FULL",
        page_size: int = DEFAULT_PAGE_SIZE,
    ) -> None:
        """Open (and, if empty, create) the database.

        argon2_params    cost used for NEW passwords; verification always uses
                         the parameters stored with each client.
        busy_timeout_ms  how long to wait for another writer.
        synchronous      SQLite durability level. ``FULL`` (default) fsyncs on
                         every commit; ``NORMAL`` is faster in WAL mode but can
                         lose the newest commits on power failure.
        page_size        only applied when the file is created.
        """
        sync = synchronous.upper() if isinstance(synchronous, str) else ""
        if sync not in _SYNCHRONOUS_MODES:
            raise ValidationError("invalid synchronous mode")
        _as_int("busy_timeout_ms", busy_timeout_ms, 0)
        if (
            not isinstance(page_size, int)
            or not 512 <= page_size <= 65536
            or page_size & (page_size - 1)
        ):
            raise ValidationError("page_size must be a power of two, 512-65536")

        self._argon2 = argon2_params or Argon2Params()
        self._dummy_salt = os.urandom(SALT_BYTES)
        self._lock = threading.RLock()
        self._conn: Optional[sqlite3.Connection] = None

        try:
            conn = sqlite3.connect(
                os.fspath(path),
                timeout=busy_timeout_ms / 1000.0,
                isolation_level=None,  # we issue BEGIN/COMMIT explicitly
                check_same_thread=False,  # guarded by self._lock
            )
        except sqlite3.Error as exc:
            raise _db_error("open", exc) from exc

        try:
            self._configure(conn, busy_timeout_ms, sync, page_size)
        except sqlite3.Error as exc:
            conn.close()
            raise _db_error("initialise", exc) from exc
        except BaseException:
            conn.close()
            raise
        self._conn = conn

    @staticmethod
    def _configure(
        conn: sqlite3.Connection, busy_ms: int, sync: str, page_size: int
    ) -> None:
        conn.execute(f"PRAGMA busy_timeout = {int(busy_ms)}")
        conn.execute(f"PRAGMA page_size = {int(page_size)}")  # new files only
        mode = conn.execute("PRAGMA journal_mode = WAL").fetchone()[0]
        if str(mode).lower() not in ("wal", "memory"):
            raise EmailDBError("WAL journal mode is not available")
        conn.execute(f"PRAGMA synchronous = {sync}")
        conn.execute("PRAGMA foreign_keys = ON")
        if conn.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            raise EmailDBError("foreign key enforcement is not available")

        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, SCHEMA_VERSION):
            raise EmailDBError("unsupported database schema version")
        conn.executescript(_SCHEMA_SQL)

    # -- lifecycle ---------------------------------------------------------

    def close(self) -> None:
        """Close the connection. Safe to call more than once."""
        with self._lock:
            conn, self._conn = self._conn, None
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error as exc:
                    raise _db_error("close", exc) from exc

    def __enter__(self) -> "EmailDatabase":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    # -- internal plumbing -------------------------------------------------

    def _require_open(self) -> sqlite3.Connection:
        if self._conn is None:
            raise EmailDBError("database is closed")
        return self._conn

    @staticmethod
    def _fetch_one(
        conn: sqlite3.Connection, sql: str, params: Sequence[object] = ()
    ) -> Optional[tuple]:
        """Run a query, return one row, and always release the statement."""
        cur = conn.execute(sql, params)
        try:
            return cur.fetchone()
        finally:
            cur.close()

    def _query_one(
        self, op: str, sql: str, params: Sequence[object] = ()
    ) -> Optional[tuple]:
        with self._lock:
            conn = self._require_open()
            try:
                return self._fetch_one(conn, sql, params)
            except sqlite3.Error as exc:
                raise _db_error(op, exc) from exc

    @contextmanager
    def _write_tx(self, op: str) -> Iterator[sqlite3.Connection]:
        """``BEGIN IMMEDIATE`` ... ``COMMIT``; roll back on any failure.

        BEGIN IMMEDIATE takes the write lock up front, so reads made inside
        the transaction (next sequence, next frame index) cannot go stale.
        """
        with self._lock:
            conn = self._require_open()
            try:
                conn.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as exc:
                raise _db_error(op, exc) from exc
            try:
                yield conn
                conn.execute("COMMIT")
            except sqlite3.Error as exc:
                self._rollback(conn)
                raise _db_error(op, exc) from exc
            except BaseException:
                self._rollback(conn)
                raise

    @staticmethod
    def _rollback(conn: sqlite3.Connection) -> None:
        try:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
        except sqlite3.Error:
            log.exception("ROLLBACK failed")

    # -- clients -----------------------------------------------------------

    @staticmethod
    def mailbox_id_for(email_id: BytesLike) -> bytes:
        """See module-level :func:`mailbox_id_for`."""
        return mailbox_id_for(email_id)

    def create_client(self, email_id: BytesLike, password: Union[str, bytes]) -> bytes:
        """Register a client and its mailbox atomically. Returns mailbox_id.

        Raises DuplicateClientError if the email_id is taken.
        """
        eid = _as_bytes("email_id", email_id, 1, MAX_EMAIL_ID_BYTES)
        pw = _password_bytes(password)
        params = self._argon2
        salt = os.urandom(SALT_BYTES)
        # The expensive hash is computed BEFORE taking any lock.
        pw_hash = _argon2(salt, params).derive(pw)
        mailbox = hashlib.sha3_256(eid).digest()
        now = _utc_iso(None)

        with self._write_tx("create_client") as conn:
            if self._fetch_one(
                conn, "SELECT 1 FROM clients WHERE email_id = ?", (eid,)
            ):
                raise DuplicateClientError("client already exists")
            conn.execute(
                "INSERT INTO clients (email_id, password_hash, password_salt, "
                "argon_iterations, argon_memory_cost, argon_lanes, "
                "argon_hash_length, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    eid,
                    pw_hash,
                    salt,
                    params.iterations,
                    params.memory_cost,
                    params.lanes,
                    params.hash_length,
                    now,
                ),
            )
            conn.execute(
                "INSERT INTO mailbox (mailbox_id, email_id, created_at) "
                "VALUES (?, ?, ?)",
                (mailbox, eid, now),
            )
        return mailbox

    def authenticate(self, email_id: BytesLike, password: Union[str, bytes]) -> bytes:
        """Verify credentials. Returns the client's mailbox_id on success.

        Raises AuthenticationError for an unknown client, a wrong password or
        a malformed credential, always with the same message.
        """
        try:
            eid = _as_bytes("email_id", email_id, 1, MAX_EMAIL_ID_BYTES)
            pw = _password_bytes(password)
        except ValidationError as exc:
            raise AuthenticationError(_INVALID_CREDENTIALS) from exc

        row = self._query_one(
            "authenticate",
            "SELECT password_hash, password_salt, argon_iterations, "
            "argon_memory_cost, argon_lanes, argon_hash_length "
            "FROM clients WHERE email_id = ?",
            (eid,),
        )
        if row is None:
            # Spend the same CPU/memory as a real check so response time does
            # not reveal whether the email_id exists.
            _argon2(self._dummy_salt, self._argon2).derive(pw)
            raise AuthenticationError(_INVALID_CREDENTIALS)

        stored_hash, salt, iterations, memory_cost, lanes, hash_length = row
        try:
            params = Argon2Params(iterations, memory_cost, lanes, hash_length)
            _argon2(salt, params).verify(pw, stored_hash)
        except InvalidKey:
            raise AuthenticationError(_INVALID_CREDENTIALS) from None
        except (ValidationError, ValueError) as exc:
            log.error("stored credential parameters are unusable")
            raise EmailDBError("stored credentials are unreadable") from exc
        return hashlib.sha3_256(eid).digest()

    def delete_client(self, email_id: BytesLike) -> None:
        """Delete a client; cascades to mailbox, emails and frames."""
        eid = _as_bytes("email_id", email_id, 1, MAX_EMAIL_ID_BYTES)
        with self._write_tx("delete_client") as conn:
            if conn.execute("DELETE FROM clients WHERE email_id = ?", (eid,)).rowcount == 0:
                raise ClientNotFoundError("client not found")

    # -- emails ------------------------------------------------------------

    def create_email(
        self,
        mailbox_id: BytesLike,
        from_bytes: BytesLike,
        subject: BytesLike,
        sent_at: Optional[datetime] = None,
    ) -> NewEmail:
        """Create the metadata row for a new, incomplete email.

        Allocates the mailbox's next sequence number atomically. Returns
        ``NewEmail(email_rowid, sequence)``. Frames are added afterwards with
        :meth:`append_email_frame`.
        """
        mid = _as_bytes("mailbox_id", mailbox_id, MAILBOX_ID_BYTES, MAILBOX_ID_BYTES)
        sender = _as_bytes("from_bytes", from_bytes, 1, MAX_FROM_BYTES)
        subj = _as_bytes("subject", subject, 0, MAX_SUBJECT_BYTES)
        sent = _utc_iso(sent_at)

        with self._write_tx("create_email") as conn:
            row = self._fetch_one(
                conn, "SELECT next_sequence FROM mailbox WHERE mailbox_id = ?", (mid,)
            )
            if row is None:
                raise ClientNotFoundError("mailbox not found")
            sequence = row[0]
            conn.execute(
                "UPDATE mailbox SET next_sequence = ? WHERE mailbox_id = ?",
                (sequence + 1, mid),
            )
            cur = conn.execute(
                "INSERT INTO emails (mailbox_id, sequence, from_bytes, subject, "
                "sent_at) VALUES (?, ?, ?, ?, ?)",
                (mid, sequence, sender, subj, sent),
            )
            email_rowid = cur.lastrowid
        assert email_rowid is not None
        return NewEmail(email_rowid, sequence)

    def append_email_frame(self, email_rowid: int, frame_data: BytesLike) -> int:
        """Store ONE frame as its own row. Returns its zero-based frame_index.

        The frame is stored exactly as given (never split, resized or merged)
        and no previously stored frame is read.

        Raises FrameTooLargeError, EmailNotFoundError, EmailStateError
        (already finalized).
        """
        rowid = _as_int("email_rowid", email_rowid, 1)
        if _frame_size(frame_data) > MAX_FRAME_DATA_BYTES:
            raise FrameTooLargeError(
                f"frame exceeds {MAX_FRAME_DATA_BYTES} bytes"
            )

        with self._write_tx("append_email_frame") as conn:
            row = self._fetch_one(
                conn, "SELECT completed FROM emails WHERE email_rowid = ?", (rowid,)
            )
            if row is None:
                raise EmailNotFoundError("email not found")
            if row[0]:
                raise EmailStateError("email is already finalized")
            # Single index seek on the (email_rowid, frame_index) primary key.
            next_index = self._fetch_one(
                conn,
                "SELECT COALESCE(MAX(frame_index), -1) + 1 FROM email_frames "
                "WHERE email_rowid = ?",
                (rowid,),
            )[0]  # type: ignore[index]
            conn.execute(
                "INSERT INTO email_frames (email_rowid, frame_index, frame_data) "
                "VALUES (?, ?, ?)",
                (rowid, next_index, frame_data),
            )
        return next_index

    def finalize_email(self, email_rowid: int) -> None:
        """Mark an email as completely received (``completed = 1``).

        Only flips the flag; it never touches frame data.
        Raises EmailNotFoundError / EmailStateError (already finalized).
        """
        rowid = _as_int("email_rowid", email_rowid, 1)
        with self._write_tx("finalize_email") as conn:
            cur = conn.execute(
                "UPDATE emails SET completed = 1 "
                "WHERE email_rowid = ? AND completed = 0",
                (rowid,),
            )
            if cur.rowcount == 0:
                exists = self._fetch_one(
                    conn, "SELECT 1 FROM emails WHERE email_rowid = ?", (rowid,)
                )
                if exists is None:
                    raise EmailNotFoundError("email not found")
                raise EmailStateError("email is already finalized")

    def mark_email_sent(self, email_rowid: int) -> None:
        """Record that the caller confirmed delivery (``sent_to_receiver = 1``).

        Call this only after delivery succeeded. The email must be finalized.
        Calling it again on an already-sent email is a harmless no-op.
        """
        rowid = _as_int("email_rowid", email_rowid, 1)
        with self._write_tx("mark_email_sent") as conn:
            cur = conn.execute(
                "UPDATE emails SET sent_to_receiver = 1 "
                "WHERE email_rowid = ? AND completed = 1",
                (rowid,),
            )
            if cur.rowcount == 0:
                exists = self._fetch_one(
                    conn, "SELECT 1 FROM emails WHERE email_rowid = ?", (rowid,)
                )
                if exists is None:
                    raise EmailNotFoundError("email not found")
                raise EmailStateError("email is not finalized")

    def delete_email(self, email_rowid: int) -> None:
        """Delete an email; its frames are removed by ``ON DELETE CASCADE``."""
        rowid = _as_int("email_rowid", email_rowid, 1)
        with self._write_tx("delete_email") as conn:
            cur = conn.execute("DELETE FROM emails WHERE email_rowid = ?", (rowid,))
            if cur.rowcount == 0:
                raise EmailNotFoundError("email not found")

    # -- reads -------------------------------------------------------------

    def get_email(self, mailbox_id: BytesLike, sequence: int) -> EmailMetadata:
        """Metadata of one email, addressed by (mailbox_id, sequence)."""
        mid = _as_bytes("mailbox_id", mailbox_id, MAILBOX_ID_BYTES, MAILBOX_ID_BYTES)
        seq = _as_int("sequence", sequence, 1)
        row = self._query_one(
            "get_email",
            f"SELECT {_EMAIL_COLUMNS} FROM emails "
            "WHERE mailbox_id = ? AND sequence = ?",
            (mid, seq),
        )
        if row is None:
            raise EmailNotFoundError("email not found")
        return EmailMetadata._from_row(row)

    def get_email_by_rowid(self, email_rowid: int) -> EmailMetadata:
        """Metadata of one email, addressed by email_rowid."""
        rowid = _as_int("email_rowid", email_rowid, 1)
        row = self._query_one(
            "get_email_by_rowid",
            f"SELECT {_EMAIL_COLUMNS} FROM emails WHERE email_rowid = ?",
            (rowid,),
        )
        if row is None:
            raise EmailNotFoundError("email not found")
        return EmailMetadata._from_row(row)

    def list_emails(
        self,
        mailbox_id: BytesLike,
        limit: int = 50,
        before_sequence: Optional[int] = None,
        *,
        completed_only: bool = False,
        unsent_only: bool = False,
    ) -> List[EmailMetadata]:
        """List metadata (newest first), at most ``limit`` rows.

        Page backwards by passing the last returned sequence as
        ``before_sequence``. ``completed_only`` hides emails still being
        received; ``unsent_only`` hides emails already delivered. Frame
        payloads are never loaded.
        """
        mid = _as_bytes("mailbox_id", mailbox_id, MAILBOX_ID_BYTES, MAILBOX_ID_BYTES)
        lim = _as_int("limit", limit, 1)
        if lim > MAX_LIST_LIMIT:
            raise ValidationError(f"limit must be <= {MAX_LIST_LIMIT}")

        sql = f"SELECT {_EMAIL_COLUMNS} FROM emails WHERE mailbox_id = ?"
        params: List[object] = [mid]
        if before_sequence is not None:
            sql += " AND sequence < ?"
            params.append(_as_int("before_sequence", before_sequence, 1))
        if completed_only:
            sql += " AND completed = 1"
        if unsent_only:
            sql += " AND sent_to_receiver = 0"
        sql += " ORDER BY sequence DESC LIMIT ?"
        params.append(lim)

        with self._lock:
            conn = self._require_open()
            try:
                cur = conn.execute(sql, params)
                try:
                    return [EmailMetadata._from_row(row) for row in cur]
                finally:
                    cur.close()
            except sqlite3.Error as exc:
                raise _db_error("list_emails", exc) from exc

    # -- frame reads -------------------------------------------------------

    _FRAME_STATE_SQL = (
        "SELECT completed, "
        "(SELECT COALESCE(MAX(frame_index), -1) + 1 FROM email_frames "
        " WHERE email_rowid = emails.email_rowid) "
        "FROM emails WHERE email_rowid = ?"
    )

    def get_frame_count(self, email_rowid: int) -> int:
        """Number of frames stored so far (index seek; reads no payloads)."""
        rowid = _as_int("email_rowid", email_rowid, 1)
        row = self._query_one("get_frame_count", self._FRAME_STATE_SQL, (rowid,))
        if row is None:
            raise EmailNotFoundError("email not found")
        return row[1]

    def iter_email_frames(
        self, email_rowid: int, *, require_completed: bool = True
    ) -> Iterator[bytes]:
        """Stream an email's frames in order, one frame in memory at a time.

        Existence and state are checked immediately (not on first ``next``).
        Each frame is fetched by its primary key in its own short query, and
        the lock is released between frames, so a slow consumer never blocks
        writers and holds no cursor or read transaction.

        The frame count is fixed when this method is called. If a frame later
        disappears (the email was deleted) the iterator raises
        EmailStateError instead of silently ending early.

        Raises EmailNotFoundError; EmailStateError if the email is not
        finalized (unless ``require_completed=False``).
        """
        rowid = _as_int("email_rowid", email_rowid, 1)
        row = self._query_one("iter_email_frames", self._FRAME_STATE_SQL, (rowid,))
        if row is None:
            raise EmailNotFoundError("email not found")
        completed, frame_count = row
        if require_completed and not completed:
            raise EmailStateError("email is not finalized")
        return self._frame_stream(rowid, frame_count)

    def _frame_stream(self, email_rowid: int, frame_count: int) -> Iterator[bytes]:
        for frame_index in range(frame_count):
            # No local variable keeps the frame alive while the consumer
            # works on it.
            yield self._fetch_frame(email_rowid, frame_index)

    def _fetch_frame(self, email_rowid: int, frame_index: int) -> bytes:
        row = self._query_one(
            "iter_email_frames",
            "SELECT frame_data FROM email_frames "
            "WHERE email_rowid = ? AND frame_index = ?",
            (email_rowid, frame_index),
        )
        if row is None:
            raise EmailStateError("frame missing; email was deleted or is corrupt")
        return row[0]
