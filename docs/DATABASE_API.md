# Email database API (`src/server/database/helpers/main.py`)

Synchronous, storage-only SQLite layer for the email server. It contains **no
networking, framing or encryption code** and does not use `asyncio`. The wire
protocol decides what a frame is; this module stores each frame exactly as
given and gives it back in order.

**Core rule:** an email body is never assembled in memory. Every transport
frame is its own row in `email_frames`. Reading streams one frame at a time.
Nothing in the module concatenates frames, copies them into another BLOB, or
uses `fetchall()` on frame data.

## Installation

- Python 3.9+ (uses only the standard-library `sqlite3`)
- SQLite 3.8.3+ (tested with 3.45.1)
- `pip install "cryptography>=44"` (Argon2id support; tested with 50.0.2). Your
  OpenSSL build must provide Argon2id; the official wheels bundle one.

No ORM, no migrations. The schema is created on first open (`CREATE ... IF NOT
EXISTS`) and `PRAGMA user_version` is set to `1`. Opening a file with any other
non-zero `user_version` raises `EmailDBError`.

## Schema

```sql
CREATE TABLE clients (
    email_id          BLOB    NOT NULL PRIMARY KEY,   -- 1..1024 bytes
    password_hash     BLOB    NOT NULL,               -- Argon2id output
    password_salt     BLOB    NOT NULL,               -- 16 bytes, os.urandom
    argon_iterations  INTEGER NOT NULL,               -- passes
    argon_memory_cost INTEGER NOT NULL,               -- KiB
    argon_lanes       INTEGER NOT NULL,               -- parallelism
    argon_hash_length INTEGER NOT NULL,               -- bytes
    created_at        TEXT    NOT NULL                -- UTC ISO-8601
);

CREATE TABLE mailbox (
    mailbox_id    BLOB    NOT NULL PRIMARY KEY,       -- SHA3-256(email_id), 32 bytes
    email_id      BLOB    NOT NULL UNIQUE             -- exactly one mailbox per client
                  REFERENCES clients(email_id) ON DELETE CASCADE,
    next_sequence INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT    NOT NULL
);

CREATE TABLE emails (
    email_rowid      INTEGER PRIMARY KEY AUTOINCREMENT,
    mailbox_id       BLOB    NOT NULL
                     REFERENCES mailbox(mailbox_id) ON DELETE CASCADE,
    sequence         INTEGER NOT NULL,                -- 1, 2, 3 ... per mailbox
    from_bytes       BLOB    NOT NULL,
    subject          BLOB    NOT NULL,
    sent_at          TEXT    NOT NULL,                -- UTC ISO-8601
    completed        INTEGER NOT NULL DEFAULT 0,      -- all frames received
    sent_to_receiver INTEGER NOT NULL DEFAULT 0,      -- delivery confirmed
    CHECK (sent_to_receiver = 0 OR completed = 1)
);
CREATE UNIQUE INDEX idx_emails_mailbox_sequence ON emails (mailbox_id, sequence);

CREATE TABLE email_frames (
    email_rowid INTEGER NOT NULL
                REFERENCES emails(email_rowid) ON DELETE CASCADE,
    frame_index INTEGER NOT NULL,                     -- zero-based
    frame_data  BLOB    NOT NULL
                CHECK (typeof(frame_data) = 'blob'
                       AND length(frame_data) <= 16777199),
    PRIMARY KEY (email_rowid, frame_index)
);
```

The listing above omits some `CHECK` clauses (type, length and range checks);
`_SCHEMA_SQL` in the module is the authoritative text.

**Relationships:** `clients 1—1 mailbox 1—N emails 1—N email_frames`, all with
`ON DELETE CASCADE`. Deleting a client removes its mailbox, emails and frames.

**Indexes:**

| Index                                                | Purpose                                                                         |
| ---------------------------------------------------- | ------------------------------------------------------------------------------- |
| `clients(email_id)` PK                               | credential lookup                                                               |
| `mailbox(mailbox_id)` PK, `mailbox(email_id)` UNIQUE | mailbox lookup, one per client                                                  |
| `idx_emails_mailbox_sequence` (unique)               | uniqueness of `(mailbox_id, sequence)`, `get_email`, newest-first `list_emails` |
| `email_frames(email_rowid, frame_index)` PK          | exact-frame fetch and `MAX(frame_index)` for appends, each a single index seek  |

Design notes: `AUTOINCREMENT` means rowids are never reused, so a stale
`email_rowid` can never point at a different email. `email_frames` is an
ordinary rowid table rather than `WITHOUT ROWID`, so large payloads are not
stored inside index pages.

## Frames

```python
MAX_FRAME_DATA_BYTES = 0xFFFFFF - 16   # 16,777,199 bytes
```

- One `append_email_frame` call writes exactly one row. Frames are never split,
  resized or merged; boundaries are preserved exactly.
- Limit enforced twice: in Python (`FrameTooLargeError`) and by a `CHECK` in the
  database.
- Zero-length frames are accepted and stored as-is.
- There is **no** total body size limit. The only ceiling is SQLite's (below).

## Email completion vs. delivery

| Flag               | Meaning                                               | Set by            |
| ------------------ | ----------------------------------------------------- | ----------------- |
| `completed`        | The server received every frame.                      | `finalize_email`  |
| `sent_to_receiver` | The caller confirmed the email reached the recipient. | `mark_email_sent` |

They are independent. A finalized email is `completed=1, sent_to_receiver=0`
until you call `mark_email_sent`, which you should do only after delivery
succeeded. An email cannot be marked sent unless it is finalized (also enforced
by a `CHECK`).

## Argon2id

Provided by `cryptography.hazmat.primitives.kdf.argon2.Argon2id`. Passwords are
hashed with `derive()` at registration and checked with `verify()` at login. A
fresh object is created for every call (Argon2id objects are single-use).

| Parameter     | Default                        | Unit               |
| ------------- | ------------------------------ | ------------------ |
| `iterations`  | 3                              | passes over memory |
| `memory_cost` | 65536                          | KiB (64 MiB)       |
| `lanes`       | 4                              | parallel lanes     |
| `hash_length` | 32                             | bytes              |
| salt          | 16 random bytes (`os.urandom`) | bytes              |

Defaults follow RFC 9106's second recommended profile (about 0.2 s on a
typical CPU). Tune them with `EmailDatabase(path, argon2_params=Argon2Params(...))`.
Every client row stores its own parameters, so changing the defaults later does
not break existing passwords. The hash is computed **before** any database lock
is taken.

Invalid credentials: an unknown email_id, a wrong password and a malformed
credential all raise `AuthenticationError("invalid credentials")`. For an
unknown email_id the module still performs an Argon2id derivation so response
time does not reveal whether the account exists.

## Public API

### `Argon2Params(iterations=3, memory_cost=65536, lanes=4, hash_length=32)`

Frozen dataclass; raises `ValidationError` for invalid values
(`memory_cost >= 8 * lanes`, `hash_length >= 4`, all ints >= 1).

### `EmailDatabase(path, *, argon2_params=None, busy_timeout_ms=5000, synchronous="FULL", page_size=16384)`

Opens or creates the database.

- `path`: file path (or `":memory:"`).
- `synchronous`: `"FULL"` fsyncs every commit (default; an acknowledged email
  survives power loss). `"NORMAL"` is faster in WAL mode but may lose the most
  recent commits on power failure (never corrupts).
- `page_size`: power of two, 512-65536; applies only when the file is created.

Also usable as a context manager (`with EmailDatabase(...) as db:`).

### Clients

| Method                                                   | Returns                                                                                                         | Raises                                    |
| -------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- | ----------------------------------------- |
| `create_client(email_id: bytes, password: str \| bytes)` | `mailbox_id` (bytes)                                                                                            | `ValidationError`, `DuplicateClientError` |
| `authenticate(email_id, password)`                       | `mailbox_id` (bytes)                                                                                            | `AuthenticationError`, `EmailDBError`     |
| `mailbox_id_for(email_id)`                               | `hashlib.sha3_256(email_id).digest()`. Pure function, no DB access; also available as the module-level `mailbox_id_for` | `ValidationError`                         |
| `delete_client(email_id)`                                | `None`; cascades to mailbox, emails, frames                                                                     | `ClientNotFoundError`                     |

`create_client` inserts the client and its mailbox in one transaction.
`email_id` is 1-1024 bytes; `password` is 1-1024 bytes (`str` is UTF-8 encoded).

### Emails

| Method                                                                                                | Returns                                              | Raises                                                                           |
| ----------------------------------------------------------------------------------------------------- | ---------------------------------------------------- | -------------------------------------------------------------------------------- |
| `create_email(mailbox_id, from_bytes, subject, sent_at=None)`                                         | `NewEmail(email_rowid, sequence)`                    | `ValidationError`, `ClientNotFoundError`                                         |
| `append_email_frame(email_rowid, frame_data)`                                                         | zero-based `frame_index`                             | `ValidationError`, `FrameTooLargeError`, `EmailNotFoundError`, `EmailStateError` |
| `finalize_email(email_rowid)`                                                                         | `None`                                               | `EmailNotFoundError`, `EmailStateError`                                          |
| `mark_email_sent(email_rowid)`                                                                        | `None` (repeat call is a no-op)                      | `EmailNotFoundError`, `EmailStateError` (not finalized)                          |
| `get_email(mailbox_id, sequence)`                                                                     | `EmailMetadata`                                      | `EmailNotFoundError`                                                             |
| `get_email_by_rowid(email_rowid)`                                                                     | `EmailMetadata`                                      | `EmailNotFoundError`                                                             |
| `list_emails(mailbox_id, limit=50, before_sequence=None, *, completed_only=False, unsent_only=False)` | `list[EmailMetadata]`, newest first, `limit` <= 1000 | `ValidationError`                                                                |
| `get_frame_count(email_rowid)`                                                                        | `int` (index seek, reads no payload)                 | `EmailNotFoundError`                                                             |
| `iter_email_frames(email_rowid, *, require_completed=True)`                                           | iterator of `bytes`, one per frame                   | `EmailNotFoundError`, `EmailStateError`                                          |
| `delete_email(email_rowid)`                                                                           | `None`; frames cascade                               | `EmailNotFoundError`                                                             |
| `close()`                                                                                             | `None`; idempotent                                   | `EmailDBError`                                                                   |

Details:

- `create_email` expects `from_bytes` (1-1024 bytes) and `subject` (0-4096
  bytes) as bytes and `sent_at` as a timezone-aware `datetime` (stored in UTC;
  `None` = now). The first email in a mailbox gets sequence `1`. These metadata
  limits are module constants (`MAX_FROM_BYTES`, `MAX_SUBJECT_BYTES`); change
  them if your protocol needs more.
- `append_email_frame` accepts `bytes`, `bytearray` or contiguous `memoryview`.
  It checks the email is unfinalized, allocates the next index with a single
  index seek (`MAX(frame_index)+1`), and inserts the row. It never reads stored
  frames.
- `finalize_email` verifies the email exists and is not finalized, then sets
  `completed = 1`. It does not read frames. It does not check that any frames
  exist or that the count is right; the transport layer owns that.
- `EmailMetadata` fields: `email_rowid, mailbox_id, sequence, from_bytes,
subject, sent_at (str, UTC ISO-8601), completed (bool), sent_to_receiver
(bool)`. It never contains frame payloads.

### Streaming: `iter_email_frames`

- Errors for a missing or unfinalized email are raised by the call itself, not
  on first `next()`. Pass `require_completed=False` to stream a partial email.
- The returned generator runs one primary-key lookup per frame
  (`WHERE email_rowid = ? AND frame_index = ?`) and yields the result. Between
  frames it holds **no cursor, no read transaction and no lock**, so a slow
  consumer never blocks writers or WAL checkpoints.
- Memory: the iterator keeps nothing. At most the frame being yielded plus the
  consumer's reference to the previous frame are alive (about 2 frames), plus
  transient copies inside SQLite while one frame is read. It is bounded by the
  frame size, not the email size. Drop your reference to each frame (or let the
  `for` loop rebind it) so it can be freed.
- The frame count is fixed when you call `iter_email_frames`. If the email is
  deleted mid-stream, the next frame fetch raises `EmailStateError` instead of
  ending silently short.
- Closing the generator early (`gen.close()`) needs no cleanup.

### Exceptions

All derive from `EmailDBError`. `str(exc)` never contains SQL, schema names, or
credential details and is safe to log or map to a client-facing error code. The
original `sqlite3` error is kept as `__cause__` and logged server-side through
the module logger (`logging.getLogger(__name__)`). Do not forward `__cause__` to clients.

| Exception                                            | Raised when                                                                                                         |
| ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `EmailDBError`                                       | base class; also generic database failure, closed database, unreadable stored credentials                           |
| `ValidationError`                                    | an argument has the wrong type, size or range                                                                       |
| `FrameTooLargeError` (subclass of `ValidationError`) | frame exceeds `MAX_FRAME_DATA_BYTES`                                                                                |
| `DuplicateClientError`                               | email_id already registered                                                                                         |
| `ClientNotFoundError`                                | `delete_client` or `create_email` target does not exist                                                             |
| `AuthenticationError`                                | bad email_id/password (always the same message)                                                                     |
| `EmailNotFoundError`                                 | email does not exist                                                                                                |
| `EmailStateError`                                    | wrong state: append to finalized email, finalize twice, mark/stream an unfinalized email, frame vanished mid-stream |

## Transactions and concurrency

- One `sqlite3` connection per `EmailDatabase`, opened with
  `check_same_thread=False` and guarded by an `RLock`. One instance can be
  shared by many threads.
- Each write method is exactly one explicit `BEGIN IMMEDIATE ... COMMIT`.
  `BEGIN IMMEDIATE` takes the write lock first, so "read next sequence / next
  frame index, then write" cannot race, even across processes. Any failure
  triggers `ROLLBACK`; a failed rollback is logged.
- SQLite allows **one writer at a time**. Concurrent writers wait up to
  `busy_timeout_ms`, then fail with `EmailDBError`.
- You may open several `EmailDatabase` instances on the same file (for example
  a dedicated one for streaming reads). WAL lets readers run alongside the
  writer.
- Reads of small metadata take the lock briefly. A frame read holds the lock
  only for that one lookup. A 16 MiB frame append holds it for the duration of
  that insert.
- Argon2id hashing happens outside the lock.

Using it from asyncio (the DB layer itself stays synchronous):

```python
frames = db.iter_email_frames(rowid)
while True:
    frame = await asyncio.to_thread(next, frames, None)
    if frame is None:
        break
    await send_frame_to_receiver(frame)
```

Plain `for frame in db.iter_email_frames(rowid): await send_frame_to_receiver(frame)`
also works but blocks the event loop during each short SQLite read.

## SQLite configuration

| Setting           | Value                                                                         |
| ----------------- | ----------------------------------------------------------------------------- |
| `journal_mode`    | `WAL` (required; open fails if unavailable)                                   |
| `foreign_keys`    | `ON` (verified at open; open fails otherwise)                                 |
| `busy_timeout`    | 5000 ms (configurable)                                                        |
| `synchronous`     | `FULL` (configurable)                                                         |
| `page_size`       | 16384 on new files. Large pages cut overflow-page chains for multi-MiB blobs. |
| `isolation_level` | `None`; transactions are explicit                                             |
| `user_version`    | 1                                                                             |

## Known SQLite limits and caveats

- Maximum BLOB/row size is `SQLITE_MAX_LENGTH`, 1,000,000,000 bytes by default.
  A frame (<= 16,777,199 bytes) is far below it.
- Maximum database size is `page_size x 4,294,967,294` pages: about 70 TB at
  16 KiB pages (17.6 TB at 4 KiB; 281 TB at 64 KiB), unless your SQLite build
  lowers `SQLITE_MAX_PAGE_COUNT`. In practice disk space and filesystem limits
  come first.
- A frame is bound as one parameter, so appending needs memory for that frame
  (plus SQLite's internal copy). Reading likewise needs roughly a few frames'
  worth, never the whole email.
- WAL needs shared memory on one host and does not work reliably on network
  filesystems.
- A large frame transaction grows the WAL until the next checkpoint. Keep
  readers short-lived (the iterator already is).
- Deleting a very large email or client (cascade) is a single transaction and
  can take a while; the file does not shrink until `VACUUM`.
- `synchronous="FULL"` fsyncs on every commit, which means once per frame.

## Example

```python
import os
import tempfile
from datetime import datetime, timezone

from server.database.helpers.main import AuthenticationError, EmailDatabase

with tempfile.TemporaryDirectory() as tmp, EmailDatabase(os.path.join(tmp, "mail.db")) as db:
    # 1. Register and authenticate
    sender_id = b"alice@example.test"
    mailbox_id = db.create_client(sender_id, "correct horse battery staple")
    assert db.authenticate(sender_id, "correct horse battery staple") == mailbox_id
    try:
        db.authenticate(sender_id, "wrong password")
    except AuthenticationError as exc:
        print("rejected:", exc)

    # 2. Receive an email frame by frame (frames come from your transport layer)
    incoming_frames = [b"Hello, ", b"this body arrives ", b"in three frames."]
    rowid, sequence = db.create_email(
        mailbox_id, b"bob@example.test", b"Greetings",
        sent_at=datetime.now(timezone.utc),
    )
    for frame in incoming_frames:
        db.append_email_frame(rowid, frame)   # one row per frame
    db.finalize_email(rowid)                  # flips completed = 1, nothing else

    # 3. Metadata only (no payloads)
    meta = db.get_email(mailbox_id, sequence)
    print(meta.subject, meta.completed, meta.sent_to_receiver)   # b'Greetings' True False
    for m in db.list_emails(mailbox_id, completed_only=True, unsent_only=True):
        print("pending delivery:", m.sequence)

    # 4. Stream frames back in order, one at a time
    received = 0
    for frame in db.iter_email_frames(rowid):
        received += len(frame)    # replace with: await send_frame_to_receiver(frame)
    print("streamed bytes:", received)

    # 5. Only after the receiver confirmed delivery
    db.mark_email_sent(rowid)
    assert db.get_email(mailbox_id, sequence).sent_to_receiver
```

## Data flow

```
sender  --frames-->  transport (decrypt/auth/frame)
                         |  create_email()          -> (email_rowid, sequence)
                         |  append_email_frame() xN -> one email_frames row each
                         |  finalize_email()        -> completed = 1
                         v
                     SQLite (WAL)  <---------------  list_emails()/get_email()
                         |
                         |  iter_email_frames()  -> frame 0, 1, 2 ... one at a time
                         v
                     transport --frames--> receiver
                         |  mark_email_sent()  (after delivery is confirmed)
```

## Integration with the application layer

`EmailServer` (`src/server/application/main.py`) opens `src/server/database/storage/email_system.db` and currently calls only `create_client()` (registration) and `authenticate()` (login), catching `DuplicateClientError` and `AuthenticationError`. The email functions (`create_email`, `append_email_frame`, `finalize_email`, `mark_email_sent`, `list_emails`, `iter_email_frames`, and so on) are not yet called by any network code.

Notes for callers: the database accepts `email_id` and `password` of 1-1024 bytes, but the application wire format limits each to 255 bytes. Calls are synchronous; Argon2id hashing in `create_client()` and `authenticate()` blocks the calling thread, so async callers should run them off the event loop. `TransportServer` also constructs an unused `EmailDatabase` on the same file.
