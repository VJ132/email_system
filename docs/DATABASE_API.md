# Email Database API

Source: `src/server/database/helpers/main.py`.

`EmailDatabase` is a synchronous SQLite storage layer. It contains no networking, transport framing, or encryption code. The application layer decides what constitutes a frame; the database stores each supplied body frame as a separate row and returns frames in index order.

**Storage rule:** message bodies are not assembled into one database BLOB by this module. `append_email_frame()` inserts one frame per call, and `iter_email_frames()` retrieves one frame at a time.

## 1. Requirements and initialization

The module uses:

- Python's standard-library `sqlite3`.
- `cryptography.hazmat.primitives.kdf.argon2.Argon2id` for password hashing.
- SQLite WAL mode and foreign-key support.

The database schema is created when an empty database is opened. The current schema version is `1`. There is no migration system: a database with a non-zero `PRAGMA user_version` other than `1` is rejected.

Example initialization:

```python
from server.database.helpers.main import EmailDatabase

db = EmailDatabase("server/database/storage/email_system.db")
```

The parent directory must already exist. `EmailDatabase` creates the database file and schema, but does not create missing parent directories.

The class supports `close()` and context-manager use:

```python
with EmailDatabase("mail.db") as db:
    ...
```

## 2. Constants and validation limits

| Constant | Value | Meaning |
|---|---:|---|
| `MAX_FRAME_DATA_BYTES` | `0xFFFFFF - 16` = 16,777,199 | Maximum plaintext body-frame size accepted by the database |
| `MAILBOX_ID_BYTES` | 32 | SHA3-256 digest length |
| `SALT_BYTES` | 16 | Random Argon2id salt length |
| `MAX_EMAIL_ID_BYTES` | 1,024 | Database-level email/account ID limit |
| `MAX_PASSWORD_BYTES` | 1,024 | Database-level password limit |
| `MAX_FROM_BYTES` | 1,024 | Database-level sender metadata limit |
| `MAX_SUBJECT_BYTES` | 4,096 | Database-level subject limit |
| `MAX_LIST_LIMIT` | 1,000 | Maximum `list_emails()` limit |
| `DEFAULT_PAGE_SIZE` | 16,384 | SQLite page size applied to newly created database files |
| `SCHEMA_VERSION` | 1 | Current schema version |

The application wire protocol is narrower than some database limits: email IDs and passwords are carried with one-byte lengths, and therefore the current CLI limits them to 255 bytes. The application CLI permits a subject up to 65,535 bytes, but the database rejects subjects over 4,096 bytes.

## 3. Password hashing

The default `Argon2Params` values are:

| Parameter | Default | Meaning |
|---|---:|---|
| `iterations` | 3 | Argon2 passes (`t`) |
| `memory_cost` | 65,536 KiB | 64 MiB of memory (`m`) |
| `lanes` | 4 | Degree of parallelism (`p`) |
| `hash_length` | 32 bytes | Derived password-hash length |

Each new account receives a fresh 16-byte salt from `os.urandom()`. The database stores the password hash, salt, and Argon2 parameters with the client row. Authentication verifies a password using the parameters stored for that account, so future changes to default parameters do not change how existing accounts are verified.

The expensive hash derivation is performed before the database write lock is acquired. It is nevertheless synchronous: an asyncio caller that invokes the method directly will block its event-loop thread while Argon2id runs.

For an unknown account, `authenticate()` performs a dummy Argon2id derivation before raising `AuthenticationError`, reducing obvious timing differences between an unknown account and an incorrect password.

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

The source schema contains additional `CHECK` constraints for BLOB types, lengths, and numeric ranges. `_SCHEMA_SQL` in `main.py` is authoritative.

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

A `NamedTuple` returned by `create_email()`:

```python
class NewEmail(NamedTuple):
    email_rowid: int
    sequence: int
```

It can be accessed using attributes or unpacked into two values.

### `EmailMetadata`

A frozen dataclass returned by metadata queries. It contains:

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

Module-level function and static `EmailDatabase.mailbox_id_for()` method. Validates the ID and returns its SHA3-256 digest (32 bytes). It does not access SQLite.

### `create_client(email_id, password) -> bytes`

1. Validates the email ID and password.
2. Generates a 16-byte random salt and derives an Argon2id password hash.
3. Calculates `mailbox_id = SHA3-256(email_id)`.
4. In one `BEGIN IMMEDIATE` transaction, inserts the client row and mailbox row.
5. Returns the mailbox ID.

Raises `DuplicateClientError` if the email ID is already registered.

### `authenticate(email_id, password) -> bytes`

Loads the stored salt and Argon2 parameters, verifies the password hash, and returns the mailbox ID on success. Unknown account, incorrect password, and malformed credential input produce the same `AuthenticationError` message.

### `delete_client(email_id) -> None`

Deletes the client row. Foreign-key cascades remove its mailbox, emails, and frames. Raises `ClientNotFoundError` when the account does not exist.

## 7. Message-writing methods

### `create_email(mailbox_id, from_bytes, subject, sent_at=None) -> NewEmail`

Creates an incomplete metadata row. If `sent_at` is omitted, the database uses the current UTC time. A supplied datetime must be timezone-aware; it is normalized to UTC and stored as ISO-8601 text with microsecond precision.

The method starts a write transaction, reads `mailbox.next_sequence`, increments that field, and inserts the message metadata row. It returns the internal `email_rowid` and the allocated mailbox sequence.

A missing mailbox raises `ClientNotFoundError`. The returned message starts with `completed = 0` and `sent_to_receiver = 0`.

### `append_email_frame(email_rowid, frame_data) -> int`

Stores exactly one supplied frame as one row in `email_frames`. It does not combine, split, resize, or read previously stored frames. The return value is the zero-based `frame_index` allocated to the inserted frame.

The method rejects frames larger than `MAX_FRAME_DATA_BYTES` and rejects appends after finalization. It checks the next index and inserts the frame in one write transaction.

### `finalize_email(email_rowid) -> None`

Changes `completed` from `0` to `1`. It does not modify or combine frame data. A missing email raises `EmailNotFoundError`; finalizing an already completed email raises `EmailStateError`.

### `mark_email_sent(email_rowid) -> None`

Sets `sent_to_receiver = 1` only for a completed email. It represents a caller-confirmed delivery state; the database cannot determine whether a network delivery actually succeeded. This method exists in the database API but is **not called by the current application layer**.

### `delete_email(email_rowid) -> None`

Deletes the message metadata row; its body frames are removed by foreign-key cascade.

## 8. Metadata-reading methods

### `get_email(mailbox_id, sequence) -> EmailMetadata`

Retrieves one message by mailbox ID and mailbox sequence. It does not require the message to be completed.

### `get_email_by_rowid(email_rowid) -> EmailMetadata`

Retrieves message metadata by its internal SQLite row ID.

### `list_emails(mailbox_id, limit=50, before_sequence=None, *, completed_only=False, unsent_only=False) -> list[EmailMetadata]`

Returns metadata only, newest first. Body frames are never loaded by this method.

- `limit` defaults to 50 and cannot exceed 1,000.
- `before_sequence`, when supplied, selects rows with a lower sequence number.
- `completed_only=True` excludes messages still being received.
- `unsent_only=True` excludes rows whose `sent_to_receiver` flag is set.

The application currently calls `list_emails(mailbox_id, completed_only=True)` without a pagination cursor or explicit limit, so it returns at most 50 completed messages.

## 9. Frame-reading methods

### `get_frame_count(email_rowid) -> int`

Returns one plus the largest frame index currently stored, or zero when no frames exist. It reads the frame index state, not the frame payloads.

### `iter_email_frames(email_rowid, require_completed=True) -> Iterator[bytes]`

Returns the message's body frames in increasing frame-index order.

- The email's existence and completion state are checked immediately when `iter_email_frames()` is called, not on the first iteration.
- By default, an incomplete email is rejected. Set `require_completed=False` to allow a partial email.
- The frame count is fixed when the iterator is created.
- Each iteration performs a separate primary-key lookup for one frame.
- No cursor, read transaction, or database lock is held while the consumer processes a yielded frame.
- If a frame disappears during iteration (for example, because the email was deleted), the iterator raises `EmailStateError` rather than silently ending early.

This keeps database-side body-reading memory bounded by the frame size rather than the total message size. The consumer still holds each returned `bytes` value until it releases its reference.

## 10. Exceptions

All public database exceptions derive from `EmailDBError`.

| Exception | Meaning |
|---|---|
| `EmailDBError` | General database failure, closed database, unavailable WAL/foreign-key configuration, or unreadable stored credentials |
| `ValidationError` | Invalid public-method argument type, size, or range |
| `FrameTooLargeError` | A frame exceeds `MAX_FRAME_DATA_BYTES` |
| `DuplicateClientError` | Account ID already registered |
| `ClientNotFoundError` | Account or mailbox does not exist |
| `AuthenticationError` | Credentials were rejected |
| `EmailNotFoundError` | Requested email does not exist |
| `EmailStateError` | Operation conflicts with the email state, or a frame is missing during iteration |

SQLite exceptions are logged server-side and wrapped in sanitized `EmailDBError` instances. The original SQLite exception is retained as `__cause__`; callers should not forward that cause to network clients.

## 11. Transactions, concurrency, and SQLite settings

The database opens one SQLite connection with `check_same_thread=False` and protects access using a re-entrant lock. Write methods use explicit `BEGIN IMMEDIATE` and `COMMIT` transactions. A failure triggers rollback.

`BEGIN IMMEDIATE` obtains the write reservation before reading the next mailbox sequence or frame index, preventing concurrent writers from allocating the same value. SQLite still permits only one writer at a time; competing writers wait up to the configured busy timeout.

Default configuration:

| Setting | Default |
|---|---|
| `journal_mode` | `WAL` |
| `foreign_keys` | `ON` and verified during initialization |
| `busy_timeout_ms` | 5,000 |
| `synchronous` | `FULL` |
| `page_size` | 16,384 for newly created files |
| `isolation_level` | `None`; explicit transactions are used |
| `user_version` | 1 |

The `synchronous` mode can be selected from `OFF`, `NORMAL`, `FULL`, or `EXTRA`. WAL is required unless SQLite reports the in-memory mode for an in-memory database.

The class is thread-safe through its lock, but it remains synchronous. When called directly from an asyncio handler, its calls block that event-loop thread. Argon2id is computed before the lock is acquired, but it also runs synchronously in the calling thread.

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

`mark_email_sent()` is not currently integrated. There is no implemented SMTP/external delivery step or sender-side sent-mail workflow.

Both `EmailServer` and `TransportServer` currently instantiate an `EmailDatabase` pointed at the same path. The transport-owned instance is unused by the current transport implementation; application/database work is performed through `EmailServer.db_ctx`.

The database stores decrypted application body frames as ordinary SQLite BLOBs. It does not encrypt message content at rest.

## 13. Minimal usage example

```python
from server.database.helpers.main import EmailDatabase

with EmailDatabase("mail.db") as db:
    alice_mailbox = db.create_client(b"alice@example.test", b"example password")
    bob_mailbox = db.create_client(b"bob@example.test", b"another password")

    new_email = db.create_email(
        mailbox_id=bob_mailbox,
        from_bytes=b"alice@example.test",
        subject=b"Hello",
    )

    db.append_email_frame(new_email.email_rowid, b"First body frame")
    db.append_email_frame(new_email.email_rowid, b"Second body frame")
    db.finalize_email(new_email.email_rowid)

    metadata = db.get_email(bob_mailbox, new_email.sequence)
    print(metadata.subject, metadata.completed)

    for frame in db.iter_email_frames(new_email.email_rowid):
        print(frame)
```

The example illustrates database operations only. The database module itself does not send frames over the network.
