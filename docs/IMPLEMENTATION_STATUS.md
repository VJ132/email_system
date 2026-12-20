# Implementation Status

This document describes behavior visible in the source at commit `4809b59` (19 December 2026). It distinguishes implemented code paths from known limitations. It is not a formal security assessment or a claim that every listed workflow has passed integration testing.

## 1. Implemented functionality

### Transport and cryptography

| Area | Current implementation |
|---|---|
| Persistent identity | Each endpoint loads an ML-DSA-65 private seed or generates a replacement when the helper cannot read the expected file. |
| Server identity pin | Client loads or bootstraps the server ML-DSA public key using TOFU. |
| Device identity registration | Client registers an ML-DSA public key once, receives a server-signed 64-byte identity token (`SHA3-512` of the public key), and presents that token on later connections. |
| Handshake binding | The server sends a fresh 32-byte `handshake_ctx` first. It is prefixed to every handshake signature context and every HKDF `info` string. |
| Client ephemeral KEM | Fresh ML-KEM-768 keypair for each client connection. |
| Client ephemeral DH | Fresh X25519 keypair for each client connection. |
| Server KEM and DH | Fresh ML-KEM-768 and X25519 keypairs are generated at the start of every handshake and are not stored on `TransportServer`. |
| Signed handshake messages | ML-DSA-65 signatures cover the exchanged ML-KEM public keys and handshake-value payloads with distinct context strings that include `handshake_ctx`. |
| Hybrid secret material | Two directional ML-KEM shared secrets and one X25519 shared secret feed the directional key schedule. |
| Directional keys | HKDF derives separate AES-GCM keys, HMAC keys, and 64-byte counters for each direction. |
| Payload protection | AES-256-GCM protects encrypted record bodies and authenticates the directional counter as AAD. |
| Header protection | HMAC-SHA3-256 authenticates each three-byte record header with its directional counter. |
| Stream completion | An authenticated all-zero header terminates an application-defined stream when `end_stream()` is called. |
| Connection state | `TransportSession` stores streams, keys, HMAC keys, and counters. The server indexes sessions by client identity token. |

### Application layer

| Operation | Current implementation |
|---|---|
| Registration | `REGISTER` creates an account and mailbox; a duplicate account returns `EMAIL_TAKEN`. |
| Login | `LOGIN` verifies the password with Argon2id and returns `AUTH_SUCCESS` or `INVALID_CREDS`. |
| Application sessions | Successful login/registration creates a 32-byte session ID with a nominal 24-hour expiry. |
| Session validation | `SEND_EMAIL`, `FETCH_HEADERS`, and `READ_EMAIL` validate the session and reject missing/expired IDs. |
| Message submission | Server resolves the recipient mailbox, inserts metadata, stores incoming body frames individually, and finalizes the message after the stream terminator. |
| Sender check | `SEND_EMAIL` metadata carries a sender ID. The server compares its mailbox ID with the session's mailbox and replies `INVALID_FROM_ID` on a mismatch. |
| Header listing | Server returns up to 50 completed message metadata records, newest sequence first. The client parser supports records split across transport frames. |
| Message retrieval | Server sends message display metadata and stored body frames for a requested mailbox sequence, then terminates the stream on the successful path. |
| Client CLI | `register`, `login`, `send`, `list`, `read [n]`, and `quit`. |

### Database layer

`EmailDatabase` is an asyncio wrapper over `aiosqlite`. It implements account and mailbox creation, Argon2id authentication (run in a worker thread), per-mailbox sequence allocation, message metadata, one-row-per-frame body storage, completion state, metadata listing, and incremental frame reads. The application awaits these functions for the current registration, login, send, list, and read flows. `mark_email_sent()` exists but is not called by the application.

See [DATABASE_API.md](DATABASE_API.md) for schema and method details.

## 2. Current runtime behavior

The server binds to all IPv6 interfaces (`::`) on port 6969. The client connects to a hard-coded IPv6 address on the same port. Both are fixed in the source.

The application database path is `src/server/database/storage/email_system.db`. The parent `storage` directory must exist; the database helper does not create it, and a missing directory surfaces as a database error on the first request. The server's and client's `keys/` subdirectories must also exist before the first run.

The source needs Python 3.12 or newer: it uses f-strings that reuse the enclosing quote character (Python 3.12) and `int.to_bytes()` with its default byte order (Python 3.11). The `tests/` directory holds a test suite for the handshake and record layer (see [TESTS.md](../tests/TESTS.md)); run it with `python tests/main.py`. The project does not currently include application-layer tests, a dependency lockfile, or packaging metadata. The `cryptography` package installed at runtime must expose the ML-KEM, ML-DSA, X25519, AES-GCM, HKDF, and Argon2id APIs imported by the source, and `aiosqlite` must be installed.

## 3. Known transport and handshake limitations

### Handshake replay and server key lifetime

Both earlier limitations are addressed. The server's handshake signatures and key derivations include a per-connection `handshake_ctx`, and replaying a recorded client handshake was rejected in testing. The server generates its ML-KEM and X25519 keypairs inside each handshake. Two points remain: the server generates those keys before receiving any client data, and it persists a client's registration record before the client proves possession of the private key.

### Multiple connections for one device token

The `client/` directory holds the identity of one client, so one device token corresponds to one running client. The server's `connections` dictionary is nevertheless keyed by the 64-byte device identity token, and a second connection that presents the same token (a second instance started from the same client directory) overwrites the existing entry. The older connection then fails. The `finally` block only removes an entry that still belongs to its own writer, but it indexes the dictionary directly and can raise `KeyError` if the newer entry has already been removed. Passing the session object directly to the application handler would remove the token lookup.

### Other transport limitations

- The first server public key is accepted through TOFU unless manually provisioned and verified out of band.
- The handshake signs individual payloads (bound to `handshake_ctx`) but has no transcript-bound Finished message or explicit key-confirmation exchange. The client returns success without waiting for the server, so it only learns that a handshake was rejected on its first read, and it accepts a replayed server transcript.
- The protocol has no version negotiation or downgrade-handling mechanism.
- The server does not apply explicit handshake or record read deadlines.
- AES-GCM nonces are 12-byte random values from `os.urandom()`; no per-key nonce registry or deterministic nonce allocation is implemented.
- The 64-byte counters have no explicit exhaustion, rollover, or rekey policy.
- `write_frame()` does not check `MAX_DATA_BYTES_PER_FRAME` or fragment oversized data. The maximum configured plaintext size is 16,777,199 bytes. The client's body sender and the server's header-listing code split data to that size themselves. A payload over the limit raises `OverflowError` after the sending counter has already advanced, so every later frame on that session fails authentication (covered by a failing test).
- A stale identity token cannot be recovered automatically: if the server no longer knows a token, it drops the connection and the client keeps presenting it until the token file is deleted.
- Key files are stored directly on disk. The helper does not set explicit filesystem permissions, implement atomic rotation, or provide secure erasure.
- `read_bytes()` catches all exceptions and treats a failed key read as unavailable. A permission or I/O error can therefore be treated like a missing key and trigger key regeneration. The server now runs this helper for every incoming connection.

## 4. Known application limitations and bugs

### Message submission

- The server does not send an application-level completion acknowledgement after it finalizes the message. The client prints `sent!` after writing the stream terminator.
- If a client disconnects during an upload, the incomplete email row is not cleaned up (the cleanup block does not handle connection errors), and the sequence number allocated at creation is never used by a completed email. The row is hidden from `list` and `read`.
- An empty recipient is answered with `NON_EXISTENT_PEER` and the connection stays usable. A `SEND_EMAIL` metadata frame that is empty or too short (`IndexError`) and an empty sender ID (`ValidationError`) still close the connection; the shipped client never sends either.
- Checked and working as intended: the sender check (a spoofed sender is rejected with `INVALID_FROM_ID`), unknown-recipient handling, and subject-length validation. The client and database both accept subjects up to 65,535 bytes.

### Message retrieval

- Invalid, out-of-range and nonexistent sequence numbers return `INVALID_SEQUENCE_NUMBER` before any stream starts.
- Reading an email that is not finalized (an upload in progress or an interrupted one) returns `INVALID_SEQUENCE_NUMBER`, and such emails are left out of `list`.
- The client decodes each frame separately, so a multi-byte UTF-8 character split across frames fails, and it prints untrusted text without removing terminal control characters.
- Only the newest 50 messages can be listed; there is no pagination.

### Application state and error handling

- Sessions are in memory and disappear on restart. They are checked lazily on send/list/read, but are not bound to a transport identity or TCP connection.
- There is no explicit server-side logout or disconnect cleanup for application sessions.
- The device identity and account identity are not linked.
- Empty `LOGIN`/`REGISTER` frames, empty credentials and unknown session IDs return error responses. The remaining unhandled inputs are listed under message submission, and database errors (`EmailDBError`) are not caught by the handler.
- Argon2id derivation runs in a worker thread and database access is awaited through `aiosqlite`, so neither blocks the event loop directly.
- The shutdown path in `start_serving()` calls `Server.close_clients()`, which does not exist before Python 3.13. On 3.12 it raises `AttributeError` before the database is closed, so the process has to be killed. With a client connected, `serve_forever()` also holds up the cleanup on 3.12 until the client disconnects.
- The client does not handle `EOFError` (Ctrl-D) or `KeyboardInterrupt` at the prompt and does not run its normal shutdown path.
- There is no rate limiting, login lockout, or general application request idempotency mechanism.
- The client strips leading/trailing whitespace from passwords before encoding them.
- The `mark_email_sent()` database method is not integrated into the application; there is no external delivery workflow or sender-side sent-mail storage.

## 5. Database and repository notes

- `EmailDatabase` is asynchronous (`aiosqlite`) and uses SQLite WAL, foreign-key enforcement, a single connection guarded by an `asyncio.Lock`, and explicit `BEGIN IMMEDIATE` write transactions.
- Only `EmailServer` owns an `EmailDatabase`; the transport layer no longer creates one.
- The database stores decrypted message-body frames as ordinary BLOBs. There is no application-level encryption at rest.
- `.gitignore` excludes `keys/`, `__pycache__/`, `*.db`, `*.db-wal`, and `*.db-shm`. Private keys and identity tokens should not be included in project archives even when they are ignored by Git.
- The `src/server/database/storage/` parent directory is not created by `EmailDatabase`; startup instructions create it explicitly.
- `pyrightconfig.json` includes client and server trees but not `src/shared`, and its `extraPaths` is the repository root. Runtime imports currently assume commands are launched from `src/`.

## 6. Recommended next engineering steps

### First: correctness and state-machine fixes

1. Return error responses for the remaining malformed requests (an empty `SEND_EMAIL` metadata frame, an empty sender ID) and for database failures instead of closing the connection.
2. Clean up incomplete email records when an upload is interrupted, including on connection errors.
3. Send an explicit success/failure acknowledgement after body storage is finalized.
4. Fix the shutdown path so the database is closed on every supported Python version.
5. Extend the test suite to the application layer: every opcode, response order, invalid input, disconnect, and multi-frame stream.

### Second: transport and identity hardening

1. Pass the session object directly to the application handler instead of indexing by token.
2. Add handshake/record timeouts, explicit frame-size checks (made before the counter advances), counter limits, and a documented nonce-use policy.
3. Design key confirmation, version negotiation, and server-key provisioning/rotation.
4. Apply restrictive file permissions, distinguish a missing key from a read error, and create key directories automatically.
5. Require proof of key possession before persisting a client registration, and add limits on registrations.

### Third: application and operational hardening

1. Bind sessions to a connection/device or define an explicit multi-device policy; add logout and cleanup.
2. Add rate limiting, password policy, application-level duplicate-request handling, and pagination.
3. Decide whether message contents should be encrypted at rest or end-to-end encrypted.
4. Add migration and backup/restore procedures for the SQLite database.
5. Update the protocol diagram to show `handshake_ctx` and the application request and response streams.

## 7. Security status

The project is a learning and protocol-engineering prototype. The custom handshake, record protocol, session model, authorization checks, key lifecycle, and storage model require further review. No production-security claim should be made based solely on the use of ML-KEM, ML-DSA, X25519, HKDF, AES-GCM, HMAC, or Argon2id.
