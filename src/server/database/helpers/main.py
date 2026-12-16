from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidKey
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import AsyncIterator
import aiosqlite
import asyncio
import sqlite3
import os

# Lengths follow the wire protocol.
MAX_EMAIL_ID_BYTES = 0xFF
MAX_PASSWORD_BYTES = 0xFF
MAX_FROM_BYTES = 0xFF
MAX_SUBJECT_BYTES = 0xFFFF
MAX_FRAME_DATA_BYTES = 0xFFFFFF - 16
SENT_AT_BYTES = 32
MAX_SEQUENCE = 2 ** 63 - 1

ARGON_ITERATIONS = 3
ARGON_MEMORY_COST = 65536
ARGON_LANES = 4
ARGON_HASH_LENGTH = 32

SCHEMA = """
BEGIN IMMEDIATE;

CREATE TABLE IF NOT EXISTS clients (
    email_id          BLOB    NOT NULL PRIMARY KEY
        CHECK (typeof(email_id) = 'blob' AND length(email_id) BETWEEN 1 AND 255),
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
        CHECK (typeof(mailbox_id) = 'blob' AND length(mailbox_id) = 32),
    email_id      BLOB    NOT NULL UNIQUE
        REFERENCES clients (email_id) ON DELETE CASCADE,
    next_sequence INTEGER NOT NULL DEFAULT 1 CHECK (next_sequence >= 1),
    created_at    TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS emails (
    email_rowid      INTEGER PRIMARY KEY AUTOINCREMENT,
    mailbox_id       BLOB    NOT NULL
        REFERENCES mailbox (mailbox_id) ON DELETE CASCADE,
    sequence         INTEGER NOT NULL CHECK (sequence >= 1),
    from_bytes       BLOB    NOT NULL CHECK (typeof(from_bytes) = 'blob' AND length(from_bytes) BETWEEN 1 AND 255),
    subject          BLOB    NOT NULL CHECK (typeof(subject) = 'blob' AND length(subject) <= 65535),
    sent_at          TEXT    NOT NULL CHECK (length(sent_at) = 32),
    completed        INTEGER NOT NULL DEFAULT 0 CHECK (completed IN (0, 1)),
    sent_to_receiver INTEGER NOT NULL DEFAULT 0 CHECK (sent_to_receiver IN (0, 1)),
    CHECK (sent_to_receiver = 0 OR completed = 1)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_emails_mailbox_sequence
    ON emails (mailbox_id, sequence);

CREATE TABLE IF NOT EXISTS email_frames (
    email_rowid INTEGER NOT NULL
        REFERENCES emails (email_rowid) ON DELETE CASCADE,
    frame_index INTEGER NOT NULL CHECK (frame_index >= 0),
    frame_data  BLOB    NOT NULL
        CHECK (typeof(frame_data) = 'blob' AND length(frame_data) <= 16777199),
    PRIMARY KEY (email_rowid, frame_index)
);

PRAGMA user_version = 1;
COMMIT;
"""

EMAIL_COLUMNS = "email_rowid, mailbox_id, sequence, from_bytes, subject, sent_at, completed, sent_to_receiver"

class EmailDBError(Exception): pass
class ValidationError(EmailDBError, ValueError): pass
class FrameTooLargeError(ValidationError): pass
class DuplicateClientError(EmailDBError): pass
class ClientNotFoundError(EmailDBError): pass
class AuthenticationError(EmailDBError): pass
class EmailNotFoundError(EmailDBError): pass
class EmailStateError(EmailDBError): pass

class NewEmail():
    def __init__(self, email_rowid: int, sequence: int) -> None:
        self.email_rowid: int = email_rowid
        self.sequence: int = sequence

class EmailMetadata():
    def __init__(self, email_rowid: int, mailbox_id: bytes, sequence: int, from_bytes: bytes, subject: bytes, sent_at: str, completed: int, sent_to_receiver: int) -> None:
        self.email_rowid: int = email_rowid
        self.mailbox_id: bytes = mailbox_id
        self.sequence: int = sequence
        self.from_bytes: bytes = from_bytes
        self.subject: bytes = subject
        self.sent_at: str = sent_at
        self.completed: bool = bool(completed)
        self.sent_to_receiver: bool = bool(sent_to_receiver)

class EmailDatabase:
    def __init__(self, path: str) -> None:
        self.path = path
        self.conn: aiosqlite.Connection | None = None
        self.closed = False
        self.lock = asyncio.Lock()
        self.dummy_salt = os.urandom(16)

    @staticmethod
    def mailbox_id_for(email_id: bytes) -> bytes:
        EmailDatabase.check_length("email_id", email_id, 1, MAX_EMAIL_ID_BYTES)
        sha3_256_ctx = hashes.Hash(hashes.SHA3_256())
        sha3_256_ctx.update(email_id)
        return sha3_256_ctx.finalize()

    @staticmethod
    def check_length(name: str, value: bytes, min_len: int, max_len: int) -> None:
        if not isinstance(value, bytes) or not min_len <= len(value) <= max_len:
            raise ValidationError(f"{name} must be {min_len} to {max_len} bytes")

    @staticmethod
    def now() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="microseconds")

    @staticmethod
    async def fetch_one(conn: aiosqlite.Connection, sql: str, params: tuple = ()) -> tuple | None:
        async with conn.execute(sql, params) as cursor:
            return await cursor.fetchone()

    # Only call this while holding self.lock.
    async def connect(self) -> aiosqlite.Connection:
        if self.closed:
            raise EmailDBError("database is closed")

        if self.conn is not None:
            return self.conn

        conn = await aiosqlite.connect(self.path, timeout=5, isolation_level=None)
        try:
            await conn.execute("PRAGMA page_size = 16384")
            await conn.execute("PRAGMA journal_mode = WAL")
            await conn.execute("PRAGMA synchronous = FULL")
            await conn.execute("PRAGMA foreign_keys = ON")

            if (await self.fetch_one(conn, "PRAGMA user_version"))[0] not in (0, 1):
                raise EmailDBError("unsupported database schema version")

            await conn.executescript(SCHEMA)
        except BaseException:
            await conn.close()
            raise

        self.conn = conn
        return conn

    async def close(self) -> None:
        async with self.lock:
            self.closed = True
            if self.conn is not None:
                await self.conn.close()
                self.conn = None

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[aiosqlite.Connection]:
        async with self.lock:
            try:
                conn = await self.connect()
                try:
                    await conn.execute("BEGIN IMMEDIATE")
                    yield conn
                    await conn.commit()
                except BaseException:
                    await conn.rollback()
                    raise
            except sqlite3.Error as e:
                raise EmailDBError("database error") from e

    async def query_all(self, sql: str, params: tuple = ()) -> list[tuple]:
        async with self.lock:
            try:
                conn = await self.connect()
                async with conn.execute(sql, params) as cursor:
                    return list(await cursor.fetchall())
            except sqlite3.Error as e:
                raise EmailDBError("database error") from e

    async def query_one(self, sql: str, params: tuple = ()) -> tuple | None:
        rows = await self.query_all(sql, params)
        return rows[0] if rows else None

    async def create_client(self, email_id: bytes, password: bytes) -> bytes:
        mailbox_id = self.mailbox_id_for(email_id)
        self.check_length("password", password, 1, MAX_PASSWORD_BYTES)

        salt = os.urandom(16)
        argon_ctx = Argon2id(salt=salt, length=ARGON_HASH_LENGTH, iterations=ARGON_ITERATIONS, lanes=ARGON_LANES, memory_cost=ARGON_MEMORY_COST)
        # Hashing is slow, so keep it off the event loop and outside the lock.
        password_hash = await asyncio.to_thread(argon_ctx.derive, password)
        created_at = self.now()

        async with self.transaction() as conn:
            if await self.fetch_one(conn, "SELECT 1 FROM clients WHERE email_id = ?", (email_id,)):
                raise DuplicateClientError("client already exists")

            await conn.execute(
                "INSERT INTO clients VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (email_id, password_hash, salt, ARGON_ITERATIONS, ARGON_MEMORY_COST, ARGON_LANES, ARGON_HASH_LENGTH, created_at)
            )
            await conn.execute(
                "INSERT INTO mailbox (mailbox_id, email_id, created_at) VALUES (?, ?, ?)",
                (mailbox_id, email_id, created_at)
            )

        return mailbox_id

    async def authenticate(self, email_id: bytes, password: bytes) -> bytes:
        try:
            mailbox_id = self.mailbox_id_for(email_id)
            self.check_length("password", password, 1, MAX_PASSWORD_BYTES)
        except ValidationError:
            raise AuthenticationError("invalid credentials")

        row = await self.query_one(
            "SELECT password_hash, password_salt, argon_iterations, argon_memory_cost, argon_lanes, argon_hash_length FROM clients WHERE email_id = ?",
            (email_id,)
        )

        if row is None:
            # Hash anyway so response time does not reveal if the email exists.
            argon_ctx = Argon2id(salt=self.dummy_salt, length=ARGON_HASH_LENGTH, iterations=ARGON_ITERATIONS, lanes=ARGON_LANES, memory_cost=ARGON_MEMORY_COST)
            await asyncio.to_thread(argon_ctx.derive, password)
            raise AuthenticationError("invalid credentials")

        password_hash, salt, iterations, memory_cost, lanes, hash_length = row
        argon_ctx = Argon2id(salt=salt, length=hash_length, iterations=iterations, lanes=lanes, memory_cost=memory_cost)
        try:
            await asyncio.to_thread(argon_ctx.verify, password, password_hash)
        except InvalidKey:
            raise AuthenticationError("invalid credentials")

        return mailbox_id

    async def delete_client(self, email_id: bytes) -> None:
        self.check_length("email_id", email_id, 1, MAX_EMAIL_ID_BYTES)

        async with self.transaction() as conn:
            cursor = await conn.execute("DELETE FROM clients WHERE email_id = ?", (email_id,))
            if cursor.rowcount == 0:
                raise ClientNotFoundError("client not found")

    async def create_email(self, mailbox_id: bytes, from_bytes: bytes, subject: bytes) -> NewEmail:
        self.check_length("mailbox_id", mailbox_id, 32, 32)
        self.check_length("from_bytes", from_bytes, 1, MAX_FROM_BYTES)
        self.check_length("subject", subject, 0, MAX_SUBJECT_BYTES)

        async with self.transaction() as conn:
            row = await self.fetch_one(conn, "SELECT next_sequence FROM mailbox WHERE mailbox_id = ?", (mailbox_id,))
            if row is None:
                raise ClientNotFoundError("mailbox not found")
            sequence = row[0]

            await conn.execute("UPDATE mailbox SET next_sequence = ? WHERE mailbox_id = ?", (sequence + 1, mailbox_id))
            cursor = await conn.execute(
                "INSERT INTO emails (mailbox_id, sequence, from_bytes, subject, sent_at) VALUES (?, ?, ?, ?, ?)",
                (mailbox_id, sequence, from_bytes, subject, self.now())
            )
            email_rowid = cursor.lastrowid

        return NewEmail(email_rowid, sequence)

    async def append_email_frame(self, email_rowid: int, frame_data: bytes) -> int:
        if len(frame_data) > MAX_FRAME_DATA_BYTES:
            raise FrameTooLargeError(f"frame exceeds {MAX_FRAME_DATA_BYTES} bytes")

        async with self.transaction() as conn:
            row = await self.fetch_one(conn, "SELECT completed FROM emails WHERE email_rowid = ?", (email_rowid,))
            if row is None:
                raise EmailNotFoundError("email not found")
            if row[0]:
                raise EmailStateError("email is already finalized")

            frame_index = (await self.fetch_one(conn, "SELECT COALESCE(MAX(frame_index), -1) + 1 FROM email_frames WHERE email_rowid = ?", (email_rowid,)))[0]
            await conn.execute("INSERT INTO email_frames VALUES (?, ?, ?)", (email_rowid, frame_index, frame_data))

        return frame_index

    async def finalize_email(self, email_rowid: int) -> None:
        async with self.transaction() as conn:
            cursor = await conn.execute("UPDATE emails SET completed = 1 WHERE email_rowid = ? AND completed = 0", (email_rowid,))
            if cursor.rowcount == 0:
                if await self.fetch_one(conn, "SELECT 1 FROM emails WHERE email_rowid = ?", (email_rowid,)) is None:
                    raise EmailNotFoundError("email not found")
                raise EmailStateError("email is already finalized")

    async def mark_email_sent(self, email_rowid: int) -> None:
        async with self.transaction() as conn:
            cursor = await conn.execute("UPDATE emails SET sent_to_receiver = 1 WHERE email_rowid = ? AND completed = 1", (email_rowid,))
            if cursor.rowcount == 0:
                if await self.fetch_one(conn, "SELECT 1 FROM emails WHERE email_rowid = ?", (email_rowid,)) is None:
                    raise EmailNotFoundError("email not found")
                raise EmailStateError("email is not finalized")

    async def delete_email(self, email_rowid: int) -> None:
        async with self.transaction() as conn:
            cursor = await conn.execute("DELETE FROM emails WHERE email_rowid = ?", (email_rowid,))
            if cursor.rowcount == 0:
                raise EmailNotFoundError("email not found")

    async def get_email(self, mailbox_id: bytes, sequence: int) -> EmailMetadata:
        self.check_length("mailbox_id", mailbox_id, 32, 32)
        if not 1 <= sequence <= MAX_SEQUENCE:
            raise ValidationError("sequence out of range")

        row = await self.query_one(f"SELECT {EMAIL_COLUMNS} FROM emails WHERE mailbox_id = ? AND sequence = ?", (mailbox_id, sequence))
        if row is None:
            raise EmailNotFoundError("email not found")
        return EmailMetadata(*row)

    async def get_email_by_rowid(self, email_rowid: int) -> EmailMetadata:
        row = await self.query_one(f"SELECT {EMAIL_COLUMNS} FROM emails WHERE email_rowid = ?", (email_rowid,))
        if row is None:
            raise EmailNotFoundError("email not found")
        return EmailMetadata(*row)

    async def list_emails(self, mailbox_id: bytes, limit: int = 50, before_sequence: int | None = None, completed_only: bool = False, unsent_only: bool = False) -> list[EmailMetadata]:
        self.check_length("mailbox_id", mailbox_id, 32, 32)
        if before_sequence is not None and not 1 <= before_sequence <= MAX_SEQUENCE:
            raise ValidationError("before_sequence out of range")
        if not 1 <= limit <= 1000:
            raise ValidationError("limit must be 1 to 1000")

        sql = f"SELECT {EMAIL_COLUMNS} FROM emails WHERE mailbox_id = ?"
        params = [mailbox_id]

        if before_sequence is not None:
            sql += " AND sequence < ?"
            params.append(before_sequence)
        if completed_only:
            sql += " AND completed = 1"
        if unsent_only:
            sql += " AND sent_to_receiver = 0"

        sql += " ORDER BY sequence DESC LIMIT ?"
        params.append(limit)

        return [EmailMetadata(*row) for row in await self.query_all(sql, tuple(params))]

    async def get_frame_count(self, email_rowid: int) -> int:
        await self.get_email_by_rowid(email_rowid)
        row = await self.query_one("SELECT COALESCE(MAX(frame_index), -1) + 1 FROM email_frames WHERE email_rowid = ?", (email_rowid,))
        return row[0]

    async def iter_email_frames(self, email_rowid: int, require_completed: bool = True) -> AsyncIterator[bytes]:
        metadata = await self.get_email_by_rowid(email_rowid)
        if require_completed and not metadata.completed:
            raise EmailStateError("email is not finalized")

        frame_count = await self.get_frame_count(email_rowid)

        # One frame in memory at a time, lock is free between frames.
        async def stream() -> AsyncIterator[bytes]:
            for frame_index in range(frame_count):
                row = await self.query_one("SELECT frame_data FROM email_frames WHERE email_rowid = ? AND frame_index = ?", (email_rowid, frame_index))
                if row is None:
                    raise EmailStateError("frame missing; email was deleted or is corrupt")
                yield row[0]

        return stream()
