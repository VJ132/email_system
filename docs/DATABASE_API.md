# Email Database API

Source: `src/server/database/helpers/main.py`.

`EmailDatabase` is an asyncio SQLite storage layer built on `aiosqlite`. It contains no networking, transport framing, or transport encryption code. The application layer decides what constitutes a frame; the database stores each supplied body frame as a separate row and returns frames in index order.

**Storage rule:** message bodies are not assembled into one database BLOB by this module. `append_email_frame()` inserts one frame per call, and `iter_email_frames()` retrieves one frame at a time.

## 1. Requirements and initialization

The module uses:

- `aiosqlite` (`pip install aiosqlite`), which runs the standard `sqlite3` module on a background thread.
- `cryptography` for Argon2id password hashing and SHA3-256.
- SQLite WAL mode and foreign-key support.

```python
from server.database.helpers.main import EmailDatabase

db = EmailDatabase("server/database/storage/email_system.db")
```

The constructor does no I/O. The connection is opened, and the schema created, on the first database operation. The parent directory must already exist.

Call `await db.close()` when finished. Operations after `close()` raise `EmailDBError`. The class is not a context manager.

The schema version is `1`. There is no migration system: a `PRAGMA user_version` other than `0` or `1` is rejected. Table constraints are only applied to newly created tables, so an existing database keeps its old constraints.

## 2. Constants and validation limits

Lengths follow the wire protocol and are checked before anything is stored.

| Value      |      Limit (bytes) | Wire source                | Constant               |
| ---------- | -----------------: | -------------------------- | ---------------------- |
| Email ID   |           1 to 255 | 1-byte length prefix       | `MAX_EMAIL_ID_BYTES`   |
| Password   |           1 to 255 | 1-byte length prefix       | `MAX_PASSWORD_BYTES`   |
| Sender ID  |           1 to 255 | 1-byte length prefix       | `MAX_FROM_BYTES`       |
| Subject    |        0 to 65,535 | 2-byte length prefix       | `MAX_SUBJECT_BYTES`    |
| Body frame | at most 16,777,199 | record layer payload limit | `MAX_FRAME_DATA_BYTES` |
| `sent_at`  |         exactly 32 | metadata record            | `SENT_AT_BYTES`        |
| Mailbox ID |         exactly 32 | SHA3-256 digest            | none                   |

Sequence numbers must be between 1 and `MAX_SEQUENCE` (2^63 - 1, the largest SQLite integer, which fits the 8-byte wire field). `list_emails()` accepts a `limit` of 1 to 1,000.

Email IDs, passwords, sender IDs, subjects and mailbox IDs must be `bytes`. `str`, `bytearray` and `memoryview` are rejected.

## 3. Password hashing

| Constant            |      Value | Meaning                      |
| ------------------- | ---------: | ---------------------------- |
| `ARGON_ITERATIONS`  |          3 | Argon2 passes (`t`)          |
| `ARGON_MEMORY_COST` | 65,536 KiB | 64 MiB of memory (`m`)       |
| `ARGON_LANES`       |          4 | Degree of parallelism (`p`)  |
| `ARGON_HASH_LENGTH` |   32 bytes | Derived password-hash length |

Each new account receives a fresh 16-byte salt from `os.urandom()`. The hash, salt, and parameters are stored with the client row, and authentication uses the stored parameters.

Hashing and verification run in a worker thread through `asyncio.to_thread`, outside the database lock.

For an unknown account, `authenticate()` performs a dummy derivation before raising `AuthenticationError`.

## 4. Schema

The current schema is equivalent to:

```sql
CREATE TABLE clients (
    email_id          BLOB    NOT NULL PRIMARY KEY,
    password_hash     BLOB    NOT NULL,
    password_salt     BLOB    NOT NULL,
    argon_iterations  INTEGER NOT NULL,
    argon_memory_cost INTEGER NOT NULL,
    argon_lanes       INTEGER NOT NULL,
    argon_hash_length INTEGER NOT NULL,
    created_at        TEXT    NOT NULL
);

CREATE TABLE mailbox (
    mailbox_id    BLOB    NOT NULL PRIMARY KEY,
    email_id      BLOB    NOT NULL UNIQUE
                  REFERENCES clients(email_id) ON DELETE CASCADE,
    next_sequence INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT    NOT NULL
);

CREATE TABLE emails (
    email_rowid      INTEGER PRIMARY KEY AUTOINCREMENT,
    mailbox_id       BLOB    NOT NULL
                     REFERENCES mailbox(mailbox_id) ON DELETE CASCADE,
    sequence         INTEGER NOT NULL,
    from_bytes       BLOB    NOT NULL,
    subject          BLOB    NOT NULL,
    sent_at          TEXT    NOT NULL,
    completed        INTEGER NOT NULL DEFAULT 0,
    sent_to_receiver INTEGER NOT NULL DEFAULT 0,
    CHECK (sent_to_receiver = 0 OR completed = 1)
);

CREATE UNIQUE INDEX idx_emails_mailbox_sequence
    ON emails(mailbox_id, sequence);

CREATE TABLE email_frames (
    email_rowid INTEGER NOT NULL
                REFERENCES emails(email_rowid) ON DELETE CASCADE,
    frame_index INTEGER NOT NULL,
    frame_data  BLOB    NOT NULL,
    PRIMARY KEY (email_rowid, frame_index)
);
```

The source schema contains additional `CHECK` constraints for BLOB types, lengths, and numeric ranges, including the wire lengths of `email_id`, `from_bytes`, `subject`, `sent_at`, and `frame_data`. `SCHEMA` in `main.py` is authoritative.

### Relationships

```text
clients 1 ── 1 mailbox 1 ── N emails 1 ── N email_frames
```

Deleting a client cascades to its mailbox, messages, and message frames. Deleting an email cascades to its frame rows.

### Table responsibilities

- `clients`: account ID, Argon2id password hash, salt, cost parameters, creation timestamp.
- `mailbox`: deterministic mailbox ID, account ID, next sequence to allocate, creation timestamp.
- `emails`: message metadata and state flags. The message body is not stored in this table.
- `email_frames`: one BLOB row per body frame, keyed by `(email_rowid, frame_index)`.

`mailbox_id` is `SHA3-256(email_id)`. Sequence numbers start at `1` and are allocated independently for each mailbox. `email_rowid` is an SQLite `AUTOINCREMENT` primary key.

## 5. Return types

### `NewEmail`

A plain class returned by `create_email()` with `email_rowid: int` and `sequence: int`. It cannot be unpacked.

### `EmailMetadata`

A plain class returned by metadata queries. It contains:

- `email_rowid: int`
- `mailbox_id: bytes`
- `sequence: int`
- `from_bytes: bytes`
- `subject: bytes`
- `sent_at: str` — UTC ISO-8601 text
- `completed: bool`
- `sent_to_receiver: bool`

It never contains body-frame payloads.

## 6. Client/account methods

### `mailbox_id_for(email_id)`

A synchronous static method (do not `await` it). Validates the ID and returns its SHA3-256 digest (32 bytes). It does not access SQLite.

### `await create_client(email_id, password) -> bytes`

1. Validates the email ID and password.
2. Generates a 16-byte random salt and derives an Argon2id password hash.
3. Calculates `mailbox_id = SHA3-256(email_id)`.
4. In one `BEGIN IMMEDIATE` transaction, inserts the client row and mailbox row.
5. Returns the mailbox ID.

Raises `DuplicateClientError` if the email ID is already registered.

### `await authenticate(email_id, password) -> bytes`

Loads the stored salt and Argon2 parameters, verifies the password hash, and returns the mailbox ID on success. Unknown account, incorrect password, and malformed credential input produce the same `AuthenticationError` message.

### `await delete_client(email_id) -> None`

Deletes the client row. Foreign-key cascades remove its mailbox, emails, and frames. Raises `ValidationError` for an invalid ID and `ClientNotFoundError` when the account does not exist.

## 7. Message-writing methods

### `await create_email(mailbox_id, from_bytes, subject) -> NewEmail`

Validates the lengths, then creates an incomplete metadata row. `sent_at` is the current UTC time as ISO-8601 text with microsecond precision.

The method starts a write transaction, reads `mailbox.next_sequence`, increments that field, and inserts the message metadata row. It returns the internal `email_rowid` and the allocated mailbox sequence.

A missing mailbox raises `ClientNotFoundError`. The returned message starts with `completed = 0` and `sent_to_receiver = 0`.

### `await append_email_frame(email_rowid, frame_data) -> int`

Stores exactly one supplied frame as one row in `email_frames`. It does not combine, split, resize, or read previously stored frames. The return value is the zero-based `frame_index` allocated to the inserted frame.

The method rejects frames larger than `MAX_FRAME_DATA_BYTES` and rejects appends after finalization. It checks the next index and inserts the frame in one write transaction.

### `await finalize_email(email_rowid) -> None`

Changes `completed` from `0` to `1`. It does not modify or combine frame data. A missing email raises `EmailNotFoundError`; finalizing an already completed email raises `EmailStateError`.

### `await mark_email_sent(email_rowid) -> None`

Sets `sent_to_receiver = 1` only for a completed email. It represents a caller-confirmed delivery state; the database cannot determine whether a network delivery actually succeeded. This method exists in the database API but is **not called by the current application layer**.

### `await delete_email(email_rowid) -> None`

Deletes the message metadata row; its body frames are removed by foreign-key cascade.

## 8. Metadata-reading methods

### `await get_email(mailbox_id, sequence) -> EmailMetadata`

Retrieves one message by mailbox ID and mailbox sequence. It does not require the message to be completed.

### `await get_email_by_rowid(email_rowid) -> EmailMetadata`

Retrieves message metadata by its internal SQLite row ID.

### `await list_emails(mailbox_id, limit=50, before_sequence=None, completed_only=False, unsent_only=False) -> list[EmailMetadata]`

Returns metadata only, newest first. Body frames are never loaded by this method.

- `limit` defaults to 50 and cannot exceed 1,000.
- `before_sequence`, when supplied, selects rows with a lower sequence number.
- `completed_only=True` excludes messages still being received.
- `unsent_only=True` excludes rows whose `sent_to_receiver` flag is set.

The application currently calls `list_emails(mailbox_id, completed_only=True)` without a pagination cursor or explicit limit, so it returns at most 50 completed messages.

## 9. Frame-reading methods

### `await get_frame_count(email_rowid) -> int`

Returns one plus the largest frame index currently stored, or zero when no frames exist. It reads the frame index state, not the frame payloads.

### `await iter_email_frames(email_rowid, require_completed=True) -> AsyncIterator[bytes]`

Await the call, then iterate with `async for`:

```python
async for frame in await db.iter_email_frames(email_rowid):
    ...
```

Returns the message's body frames in increasing frame-index order.

- The email's existence and completion state are checked when the call is awaited, not on the first iteration.
- By default, an incomplete email is rejected. Set `require_completed=False` to allow a partial email.
- The frame count is fixed when the iterator is created.
- Each iteration performs a separate primary-key lookup for one frame.
- No cursor, read transaction, or database lock is held while the consumer processes a yielded frame.
- If a frame disappears during iteration (for example, because the email was deleted), the iterator raises `EmailStateError` rather than silently ending early.

This keeps database-side body-reading memory bounded by the frame size rather than the total message size. The consumer still holds each returned `bytes` value until it releases its reference.

## 10. Exceptions

All database exceptions derive from `EmailDBError`.

| Exception              | Meaning                                                                          |
| ---------------------- | -------------------------------------------------------------------------------- |
| `EmailDBError`         | General database failure, closed database, or unsupported schema version         |
| `ValidationError`      | Invalid size or range; also a subclass of `ValueError`                           |
| `FrameTooLargeError`   | A frame exceeds `MAX_FRAME_DATA_BYTES`                                           |
| `DuplicateClientError` | Account ID already registered                                                    |
| `ClientNotFoundError`  | Account or mailbox does not exist                                                |
| `AuthenticationError`  | Credentials were rejected                                                        |
| `EmailNotFoundError`   | Requested email does not exist                                                   |
| `EmailStateError`      | Operation conflicts with the email state, or a frame is missing during iteration |

SQLite exceptions are wrapped in `EmailDBError` with the original kept as `__cause__`. They are not logged by this module.

## 11. Transactions, concurrency, and SQLite settings

The database uses one connection guarded by an `asyncio.Lock`, so operations run one at a time without blocking the event loop. Use one instance from a single event loop; it is not thread-safe.

Write methods use `BEGIN IMMEDIATE` and `COMMIT`, with rollback on failure. This prevents two writers from allocating the same sequence number or frame index.

| Setting           | Value                          |
| ----------------- | ------------------------------ |
| `journal_mode`    | `WAL`                          |
| `foreign_keys`    | `ON`                           |
| busy timeout      | 5 seconds                      |
| `synchronous`     | `FULL`                         |
| `page_size`       | 16,384 for newly created files |
| `isolation_level` | `None`; explicit transactions  |
| `user_version`    | 1                              |

These settings are fixed.

## 12. Current application integration

`EmailServer` uses the database for:

- `create_client()` during registration.
- `authenticate()` during login.
- `mailbox_id_for()` and `create_email()` when submitting a message.
- `append_email_frame()` for every incoming body frame.
- `delete_email()` if body reception fails.
- `finalize_email()` after the authenticated body-stream terminator.
- `list_emails()` for mailbox headers.
- `get_email()` and `iter_email_frames()` for message retrieval.

`mark_email_sent()` is not currently integrated. The server does not yet call `close()`.

The database stores decrypted body frames as ordinary SQLite BLOBs, with no encryption at rest.

## 13. Minimal usage example

```python
import asyncio
from server.database.helpers.main import EmailDatabase

async def main():
    db = EmailDatabase("mail.db")
    try:
        await db.create_client(b"alice@example.test", b"example password")
        bob_mailbox = await db.create_client(b"bob@example.test", b"another password")

        new_email = await db.create_email(bob_mailbox, b"alice@example.test", b"Hello")
        await db.append_email_frame(new_email.email_rowid, b"First body frame")
        await db.finalize_email(new_email.email_rowid)

        async for frame in await db.iter_email_frames(new_email.email_rowid):
            print(frame)
    finally:
        await db.close()

asyncio.run(main())
```
