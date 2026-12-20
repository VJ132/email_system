# Threat Model and Security Boundaries

## 1. Status and intended use

This is an experimental custom client/server protocol built from standardized cryptographic primitives. It has not undergone formal verification or independent cryptographic/security review. The use of ML-KEM, ML-DSA, X25519, HKDF, AES-GCM, HMAC, and Argon2id does not by itself prove the security of their composition or of the surrounding application.

The project is suitable for experimentation and learning. It should not be used to protect real email, real passwords, private communications, or other sensitive data.

## 2. Assets

The implementation handles the following security-sensitive assets:

- Account email IDs and passwords.
- Password hashes, Argon2id salts, and stored cost parameters.
- Mailbox metadata and message-body frames.
- Client and server ML-DSA private seeds.
- Client identity tokens and the server's registered client public-key records.
- The client's pinned server ML-DSA public key.
- Handshake KEM/DH private keys and shared secrets.
- Directional AES keys, HMAC keys, and record counters.
- Application session IDs and their mailbox associations.

The SQLite database contains plaintext account identifiers and message content, plus password hashes and salts. The transport protects data in transit but does not provide message-content encryption at rest.

## 3. Network adversary

The intended transport threat model considers an attacker who can observe, delay, inject, replay, reorder, modify, truncate, or drop TCP traffic. Signatures, KEM, X25519, HKDF, HMAC, and AEAD are used to authenticate handshake payloads and protect record data, subject to the protocol and implementation limitations below.

Replay of a recorded handshake is addressed by a server-chosen 32-byte value (`handshake_ctx`) that is included in every handshake signature and key derivation. In testing, replaying captured client handshake bytes against a live server was rejected, and the existing session was not affected. This is an observed behavior of the current code, not a formal proof. The test suite in `tests/` repeats this check and also flips a bit in every handshake field in both directions; see [TESTS.md](../tests/TESTS.md).

The implementation does not attempt to guarantee availability against an attacker who can block traffic, hold connections open, exhaust CPU/memory, or consume storage.

## 4. Implemented protection mechanisms

### Signed device and server identities

Persistent ML-DSA-65 keys sign the exchanged ML-KEM public keys and handshake-value payloads. Different context strings are used for different handshake message types, and each is prefixed with the per-connection `handshake_ctx` sent by the server. The client stores the server public key after first contact and reuses it as a TOFU pin.

The client registers its device public key with the server and receives a server-signed 64-byte identity token. Later connections present that token so the server can retrieve the registered public key.

### Hybrid key establishment

The handshake establishes two independent ML-KEM-768 shared secrets, one for each traffic direction, and one X25519 shared secret. HKDF derives separate directional AES-GCM keys, HMAC keys, and counters.

### Record protection

AES-256-GCM encrypts and authenticates each record body, using the directional counter as AAD. HMAC-SHA3-256 authenticates the three-byte record header together with the updated directional counter. The header HMAC is checked before the receiver reads the declared body length.

The all-zero stream terminator is also authenticated with HMAC and consumes a counter value.

### Password storage

The database stores Argon2id password hashes with per-account random salts and the parameters used to create each hash. Authentication failures are deliberately reported with a common error, and an unknown account triggers a dummy Argon2id derivation.

## 5. Trust assumptions and limitations

### First-contact server identity is TOFU

When the client has no stored server public key, it accepts the key sent over the connection and saves it. There is no independent certificate authority, trusted fingerprint, or out-of-band verification in the bootstrap exchange. An active attacker present during first contact may substitute the key. TOFU helps detect a changed key on later connections; it does not authenticate the initial key independently.

### No explicit key confirmation or full transcript binding

The implementation signs individual public keys and handshake-value payloads with ML-DSA context strings that include the per-connection `handshake_ctx`, and mixes `handshake_ctx` into every HKDF derivation. This ties the messages to one connection. It does not send a transcript-bound Finished message or perform explicit key confirmation, and the full ordered transcript is not bound into a final confirmation value. The client returns success without waiting for a reply from the server, so a rejected handshake is only noticed on its first read, and the client accepts a replayed server transcript (an unusable channel, since an attacker cannot produce valid HMACs). Protocol version negotiation and downgrade handling are not specified.

### Server KEM and X25519 keys are generated per handshake

The client and the server each generate fresh ML-KEM-768 and X25519 keypairs for every connection. On the server, `fetch_self_keys()` runs at the start of each `establish_symmetric_keys()` call and the keys are not stored on `TransportServer`, so they are not reused.

This matches the intended per-handshake lifecycle. The project still makes no forward-secrecy claim: the ML-DSA identities are long-lived, there is no key-confirmation step, and the complete composition has not been reviewed. Because the server now generates keys before it has received any data from the client, each incoming connection costs the server key generation work.

### Random AES-GCM nonces

The implementation generates a random 96-bit nonce with `os.urandom(12)` for each frame. It does not maintain a nonce registry or derive nonces from the record counter. AES-GCM requires nonce uniqueness under a key; the implementation has no explicit bound or collision-management policy for the number of records encrypted under one traffic key.

### Record-counter lifecycle

Directional counters are 64 bytes, incremented as big-endian integers, and authenticated with each record. The code does not define an exhaustion, rollover, rekey, or maximum-record policy. The counters protect ordering within one established transport session; they do not prevent a user from intentionally submitting the same application operation again in a new session.

### Frame-size and availability controls

The 24-bit header limits its declared encrypted body length. The configured maximum plaintext frame payload is 16,777,199 bytes. The record `write_frame()` does not enforce that maximum or fragment large payloads; the client's body sender and the server's header-listing code split data to that size themselves. A payload over the limit raises `OverflowError` after the sending counter has already advanced, so every later frame on that session fails authentication. Handshake and record reads have no explicit deadlines. The server also writes a client's registration record to disk before the client has proved possession of the matching private key. The application does not impose comprehensive per-account, per-connection, or aggregate storage limits.

### Key-file handling

Persistent ML-DSA private seeds, device tokens, and the server key pin are stored as ordinary local files. The code does not explicitly set restrictive file permissions, provide an atomic rotation process, encrypt key files at rest, or securely erase old keys. `read_bytes()` catches all exceptions and returns `None`; an I/O or permission failure can be treated as if a key file were missing and trigger key generation. The server runs this helper for every incoming connection, so a transient read error on its signing seed can replace that seed on any connection.

Private key files and identity tokens are local secrets. They are ignored by the repository's `.gitignore`, but project archives must also exclude them. If a real private key or token has been distributed, treat it as exposed and rotate/re-register it.

## 6. Application-layer security boundaries

### Transport encryption is not end-to-end encryption

The client encrypts transport records to the server. The server decrypts them before processing the application payload and writing message-body frames to SQLite. The server can read message contents, and someone with access to the database can read stored message bodies. There is no sender-to-recipient end-to-end encryption.

### Content is not encrypted at rest

`email_frames.frame_data` stores the decrypted application body-frame bytes directly as SQLite BLOBs. The database also stores sender IDs, subjects, and timestamps as ordinary values. File-system and database access controls are therefore part of the security boundary.

### Device identity and account identity are separate

A registered ML-DSA device identity is not linked to an application account. Any device that can complete the transport handshake can attempt to log in to any account if it knows the credentials. The application does not implement per-account device authorization or device revocation.

### Session properties

Application session IDs are 32 bytes and are stored in an in-memory dictionary with a nominal 24-hour monotonic-clock expiry. The server checks sessions on send, list, and read requests. Sessions are lost on restart, are not bound to a transport token or TCP connection, and are not explicitly removed on disconnect. There is no logout request or session refresh protocol. A request carrying a session ID the server has never issued is treated as expired and returns `SESSION_EXPIRED`.

### Sender identity is checked against the session

The `SEND_EMAIL` metadata frame includes a sender ID supplied by the client. The server derives the mailbox ID from that value and compares it with the mailbox ID of the validated session. On a mismatch it replies `INVALID_FROM_ID` and does not create the email. The sender ID therefore cannot claim a different account than the one the session belongs to.

### Send/read state-machine behavior

The following behaviors were verified against the current code:

- An unknown recipient returns `NON_EXISTENT_PEER`; both sides return to their request loops and the connection stays usable.
- An invalid or missing sequence number returns `INVALID_SEQUENCE_NUMBER` immediately after `SESSION_VALIDATED`, with no stream to terminate.
- An email that is not finalized is treated as missing and returns `INVALID_SEQUENCE_NUMBER`.
- Empty `LOGIN` and `REGISTER` frames, empty credentials, an empty recipient and unknown session IDs return error responses and leave the connection usable.
- The client splits message bodies by encoded byte length.

Remaining issues:

- The client prints `sent!` after writing the body-stream terminator; it does not receive a server-side finalization acknowledgement.
- If a client disconnects during an upload, the incomplete email row and its allocated sequence number are not cleaned up. The row is hidden from `list` and `read`.
- A `SEND_EMAIL` metadata frame that is empty or too short, or an empty sender ID, raises an unhandled exception and closes the connection. Database errors (`EmailDBError`) are not caught by the handler.

These issues affect correctness and availability. They should be fixed before the application is used with untrusted clients.

### Password handling and authentication controls

Passwords are sent inside the encrypted client/server transport, so the server necessarily receives them in plaintext before hashing. The database stores Argon2id hashes, not plaintext passwords. There is no end-to-end credential protocol, rate limiting, lockout, or multi-factor authentication. The CLI strips leading and trailing whitespace from passwords before encoding them.

The inspected source does not print the raw application request frame or password to standard output. Server log statements report connection and handshake events rather than the payload bytes. This does not make credentials safe from process memory, debugging tools, or server compromise.

### Blocking work and resource exhaustion

Argon2id derivation runs in a worker thread through `asyncio.to_thread`, and SQLite access goes through `aiosqlite` on a background thread with one lock-guarded connection, so neither blocks the event loop directly. The application still has limited malformed-request handling and no comprehensive request-size, connection-count, timeout, or storage quotas.

## 7. Deployment boundaries

- The server binds to all IPv6 interfaces (`::`) on port `6969`. There is no access control beyond the handshake, so the listener is reachable from any network the host exposes it on.
- The client connects to a hard-coded IPv6 address on port `6969`; endpoint configuration and remote certificate/fingerprint provisioning are not implemented.
- The database uses SQLite WAL and should reside on a local filesystem that supports the required shared-memory behavior. It is not designed for concurrent use from a network filesystem.
- The database storage directory and the `keys/` subdirectories must exist before startup (see the README).
- The current application is single-server and does not interoperate with SMTP or external mail infrastructure.

## 8. Out of scope

The current source does not provide:

- Independent first-contact authentication of the server key.
- A transcript-bound handshake confirmation or a formal protocol proof.
- A reviewed claim of post-quantum security for the complete composition.
- End-to-end message encryption or database content encryption at rest.
- SMTP delivery, server-to-server routing, or external mail interoperability.
- Strong availability guarantees or comprehensive denial-of-service protection.
- Application-level idempotency or replay controls for operations repeated in a new session.
- Production key rotation, revocation, recovery, or secure-erasure procedures.

## 9. Minimum hardening priorities

1. Implement a transcript-bound handshake confirmation, protocol versioning, and independently verified server identity provisioning; review the complete key lifecycle.
2. Return error responses for the remaining malformed requests and database errors instead of closing the connection.
3. Finish the send hardening: acknowledge finalization and clean up interrupted uploads.
4. Add frame-size enforcement (before the counter advances), stream/read deadlines, counter-use limits, and a documented AES-GCM nonce-use policy.
5. Harden key-file permissions and rotation; distinguish a missing key file from a read error; exclude all key directories from distributable archives.
6. Add rate limits and request quotas, and require proof of key possession before persisting a client registration.
7. Decide whether messages require at-rest encryption or recipient-only end-to-end encryption.
8. Extend the automated tests to the application layer and obtain independent cryptographic and implementation review before handling sensitive data.
