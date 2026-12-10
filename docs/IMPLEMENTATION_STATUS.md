# Implementation Status

This document describes behavior visible in the source archive reviewed on 11 December 2026. It distinguishes implemented code paths from known limitations. It is not a formal security assessment or a claim that every listed workflow has passed integration testing.

## 1. Implemented functionality

### Transport and cryptography

| Area | Current implementation |
|---|---|
| Persistent identity | Each endpoint loads an ML-DSA-65 private seed or generates a replacement when the helper cannot read the expected file. |
| Server identity pin | Client loads or bootstraps the server ML-DSA public key using TOFU. |
| Device identity registration | Client registers an ML-DSA public key once, receives a server-signed 64-byte identity token, and presents that token on later connections. |
| Client ephemeral KEM | Fresh ML-KEM-768 keypair for each client connection. |
| Client ephemeral DH | Fresh X25519 keypair for each client connection. |
| Server KEM and DH | ML-KEM-768 and X25519 keypairs are generated once in `TransportServer.__init__` and reused until the process exits. |
| Signed handshake messages | ML-DSA-65 signatures cover the exchanged ML-KEM public keys and handshake-value payloads with distinct context strings. |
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
| Header listing | Server returns up to 50 completed message metadata records, newest sequence first. The client parser supports records split across transport frames. |
| Message retrieval | Server sends message display metadata and stored body frames for a requested mailbox sequence, then terminates the stream on the successful path. |
| Client CLI | `register`, `login`, `send`, `list`, `read [n]`, and `quit`. |

### Database layer

`EmailDatabase` implements account and mailbox creation, Argon2id authentication, per-mailbox sequence allocation, message metadata, one-row-per-frame body storage, completion state, metadata listing, and incremental frame reads. The application calls these functions for the current registration, login, send, list, and read flows. `mark_email_sent()` exists but is not called by the application.

See [DATABASE_API.md](DATABASE_API.md) for schema and method details.

## 2. Current runtime behavior

The server binds to IPv6 `localhost:6969`. The client connects to the same host and port. The listener address and port are hard-coded.

The application database path is `src/server/database/storage/email_system.db`. The parent `storage` directory must exist before the server starts; the database helper does not create it.

The project does not currently include an automated test suite, dependency lockfile, or packaging metadata. The cryptography package installed at runtime must expose the ML-KEM, ML-DSA, X25519, AES-GCM, HKDF, and Argon2id APIs imported by the source.

## 3. Known transport and handshake limitations

### Server key reuse

The client generates fresh ML-KEM and X25519 keypairs for each connection. The server generates both keypairs once in `TransportServer.__init__` and reuses them for every client handshake until the process exits. This does not provide the intended per-handshake server ephemeral-key lifecycle. The server keys should be generated within the connection handshake and discarded afterwards.

### Multiple connections for one device token

The server's `connections` dictionary is keyed by the 64-byte device identity token. A new connection using the same token overwrites the existing dictionary entry. The `finally` block checks the writer before removing an entry, preventing an older connection from deleting a newer entry; however, while both are open, the older handler's token-based calls can resolve to the newer session. Either reject duplicate active connections, key handlers by a unique connection ID, or pass the session object directly.

### Other transport limitations

- The first server public key is accepted through TOFU unless manually provisioned and verified out of band.
- The handshake signs individual payloads but has no transcript-bound Finished message or explicit key-confirmation exchange.
- The protocol has no version negotiation or downgrade-handling mechanism.
- The server does not apply explicit handshake or record read deadlines.
- AES-GCM nonces are 12-byte random values from `os.urandom()`; no per-key nonce registry or deterministic nonce allocation is implemented.
- The 64-byte counters have no explicit exhaustion, rollover, or rekey policy.
- `write_frame()` does not check `MAX_DATA_BYTES_PER_FRAME` or fragment oversized data. The maximum configured plaintext size is 16,777,199 bytes.
- Key files are stored directly on disk. The helper does not set explicit filesystem permissions, implement atomic rotation, or provide secure erasure.
- `read_bytes()` catches all exceptions and treats a failed key read as unavailable. A permission or I/O error can therefore be treated like a missing key and trigger key regeneration.

## 4. Known application limitations and bugs

### Message submission

- The client checks `len(lines)` in the body chunking loop rather than `len(body)`. Its byte slicing is therefore not a correct body-size chunker.
- If a recipient does not exist, the server sends `NON_EXISTENT_PEER` and returns to its outer request loop. The client prints the error but still reads and sends a body. The two sides then disagree about the current protocol state.
- The server trusts the sender ID supplied in the email metadata frame. It does not derive the sender ID from the mailbox associated with the session, so sender spoofing is possible.
- The server does not send an application-level completion acknowledgement after it finalizes the message. The client prints `sent!` after writing the stream terminator.
- The CLI permits a subject length up to 65,535 bytes, but the database's maximum subject size is 4,096 bytes.

### Message retrieval

- The server emits `STREAMING_EMAIL_BODY` before looking up the requested sequence.
- When parsing/lookup fails, the server sends `INVALID_SEQUENCE_NUMBER` after that streaming status and does not send a stream terminator.
- The client expects `INVALID_SEQUENCE_NUMBER` immediately after `SESSION_VALIDATED`. It instead reads `STREAMING_EMAIL_BODY`, then waits for the terminator while the server waits for another request. Invalid reads can therefore block and desynchronize the connection.

### Application state and error handling

- Sessions are in memory and disappear on restart. They are checked lazily on send/list/read, but are not bound to a transport identity or TCP connection.
- There is no explicit server-side logout or disconnect cleanup for application sessions.
- The device identity and account identity are not linked.
- Malformed request fields can raise `ValueError` from `split_data()`; not all parsing/database exceptions are mapped to application error responses.
- The send CLI does not validate every expected response opcode before continuing.
- Argon2id and SQLite operations run synchronously inside asynchronous request handlers and can block the event loop.
- There is no rate limiting, login lockout, or general application request idempotency mechanism.
- The client strips leading/trailing whitespace from passwords before encoding them.
- The `mark_email_sent()` database method is not integrated into the application; there is no external delivery workflow or sender-side sent-mail storage.

## 5. Database and repository notes

- `EmailDatabase` is synchronous and uses SQLite WAL, foreign-key enforcement, a re-entrant lock, and explicit write transactions.
- Both `EmailServer` and `TransportServer` currently instantiate `EmailDatabase` on the same file. The transport-owned instance is unused by the current transport code.
- The database stores decrypted message-body frames as ordinary BLOBs. There is no application-level encryption at rest.
- `.gitignore` excludes `keys/`, `__pycache__/`, `*.db`, `*.db-wal`, and `*.db-shm`. Private keys and identity tokens should not be included in project archives even when they are ignored by Git.
- The `src/server/database/storage/` parent directory is not created by `EmailDatabase`; startup instructions create it explicitly.
- `pyrightconfig.json` includes client and server trees but not `src/shared`, and its `extraPaths` is the repository root. Runtime imports currently assume commands are launched from `src/`.

## 6. Recommended next engineering steps

### First: correctness and state-machine fixes

1. Fix body chunking to iterate over the encoded body length and enforce the maximum frame size before calling `write_frame()`.
2. Make recipient-not-found handling terminate the send operation cleanly on both client and server.
3. Look up a message before sending `STREAMING_EMAIL_BODY`; return `INVALID_SEQUENCE_NUMBER` as a complete, properly terminated response.
4. Derive the sender address from the validated session rather than accepting it from the client.
5. Send an explicit success/failure acknowledgement after body storage is finalized.
6. Add automated tests for every opcode, response order, invalid input, disconnect, and multi-frame stream.

### Second: transport and identity hardening

1. Generate server ML-KEM and X25519 keypairs per connection.
2. Replace token-only connection indexing with safe per-connection state, and define behavior for simultaneous connections using one device token.
3. Add handshake/record timeouts, explicit frame-size checks, counter limits, and a documented nonce-use policy.
4. Design transcript binding, key confirmation, version negotiation, and server-key provisioning/rotation.
5. Apply restrictive file permissions and safer key-file creation/rotation behavior.

### Third: application and operational hardening

1. Move Argon2id and blocking database operations off the asyncio event loop.
2. Define consistent parsing and error responses for malformed requests and database failures.
3. Bind sessions to a connection/device or define an explicit multi-device policy; add logout and cleanup.
4. Add rate limiting, password policy, application-level duplicate-request handling, and pagination.
5. Decide whether message contents should be encrypted at rest or end-to-end encrypted.
6. Add migration and backup/restore procedures for the SQLite database.
7. Update the protocol diagram to include application request and response streams.

## 7. Security status

The project is a learning and protocol-engineering prototype. The custom handshake, record protocol, session model, authorization checks, key lifecycle, and storage model require further review. No production-security claim should be made based solely on the use of ML-KEM, ML-DSA, X25519, HKDF, AES-GCM, HMAC, or Argon2id.
