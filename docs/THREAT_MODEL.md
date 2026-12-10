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

The implementation does not attempt to guarantee availability against an attacker who can block traffic, hold connections open, exhaust CPU/memory, or consume storage.

## 4. Implemented protection mechanisms

### Signed device and server identities

Persistent ML-DSA-65 keys sign the exchanged ML-KEM public keys and handshake-value payloads. Different context strings are used for different handshake message types. The client stores the server public key after first contact and reuses it as a TOFU pin.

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

### Handshake messages are not transcript-bound

The implementation signs individual public keys and handshake-value payloads with ML-DSA context strings. It does not send a transcript-bound Finished message or perform explicit key confirmation. The full ordered handshake transcript is not bound into a final confirmation value. Protocol version negotiation and downgrade handling are not specified.

### Server KEM and X25519 keys are reused across handshakes

The client generates fresh ML-KEM-768 and X25519 keypairs for each connection. The server generates its corresponding keypairs once in `TransportServer.__init__` and reuses them until the process exits.

This defeats the intended per-handshake server ephemeral-key lifecycle. In particular, compromise of the reused server X25519 private key and ML-KEM private key can expose the server's shared-secret contribution for recorded client-to-server handshakes from that process lifetime. The security consequences differ by traffic direction because the opposite KEM secret is encapsulated to the client's per-connection KEM public key. The current protocol should not claim forward secrecy without correcting and reviewing the key lifecycle.

### Random AES-GCM nonces

The implementation generates a random 96-bit nonce with `os.urandom(12)` for each frame. It does not maintain a nonce registry or derive nonces from the record counter. AES-GCM requires nonce uniqueness under a key; the implementation has no explicit bound or collision-management policy for the number of records encrypted under one traffic key.

### Record-counter lifecycle

Directional counters are 64 bytes, incremented as big-endian integers, and authenticated with each record. The code does not define an exhaustion, rollover, rekey, or maximum-record policy. The counters protect ordering within one established transport session; they do not prevent a user from intentionally submitting the same application operation again in a new session.

### Frame-size and availability controls

The 24-bit header limits its declared encrypted body length. The configured maximum plaintext frame payload is 16,777,199 bytes. The record `write_frame()` does not enforce that maximum or fragment large payloads. Handshake and record reads have no explicit deadlines. The application does not impose comprehensive per-account, per-connection, or aggregate storage limits.

### Key-file handling

Persistent ML-DSA private seeds, device tokens, and the server key pin are stored as ordinary local files. The code does not explicitly set restrictive file permissions, provide an atomic rotation process, encrypt key files at rest, or securely erase old keys. `read_bytes()` catches all exceptions and returns `None`; an I/O or permission failure can be treated as if a key file were missing and trigger key generation.

Private key files and identity tokens are local secrets. They are ignored by the repository's `.gitignore`, but project archives must also exclude them. If a real private key or token has been distributed, treat it as exposed and rotate/re-register it.

## 6. Application-layer security boundaries

### Transport encryption is not end-to-end encryption

The client encrypts transport records to the server. The server decrypts them before processing the application payload and writing message-body frames to SQLite. The server can read message contents, and someone with access to the database can read stored message bodies. There is no sender-to-recipient end-to-end encryption.

### Content is not encrypted at rest

`email_frames.frame_data` stores the decrypted application body-frame bytes directly as SQLite BLOBs. The database also stores sender IDs, subjects, and timestamps as ordinary values. File-system and database access controls are therefore part of the security boundary.

### Device identity and account identity are separate

A registered ML-DSA device identity is not linked to an application account. Any device that can complete the transport handshake can attempt to log in to any account if it knows the credentials. The application does not implement per-account device authorization or device revocation.

### Session properties

Application session IDs are 32 bytes and are stored in an in-memory dictionary with a nominal 24-hour monotonic-clock expiry. The server checks sessions on send, list, and read requests. Sessions are lost on restart, are not bound to a transport token or TCP connection, and are not explicitly removed on disconnect. There is no logout request or session refresh protocol.

### Sender identity is client-controlled

The `SEND_EMAIL` metadata frame includes a sender ID supplied by the client. The server writes that value to the email metadata without checking it against the mailbox associated with the validated session. A client can therefore spoof the displayed sender identity.

### Send/read state-machine errors

- If the recipient does not exist, the server sends `NON_EXISTENT_PEER` and returns to its request loop. The client still proceeds to transmit body data, creating a protocol-state mismatch.
- For an invalid read sequence, the server sends `STREAMING_EMAIL_BODY` before looking up the message. It then sends `INVALID_SEQUENCE_NUMBER` without a stream terminator. The client expects the error before the streaming status and may wait indefinitely for the terminator.
- The client prints `sent!` after writing the body-stream terminator; it does not receive a server-side finalization acknowledgement.
- The body chunking loop uses `len(lines)` rather than `len(body)`, and the record layer does not enforce the maximum frame payload.

These issues affect correctness and can cause connection desynchronization. They should be fixed before the application is used with untrusted clients.

### Password handling and authentication controls

Passwords are sent inside the encrypted client/server transport, so the server necessarily receives them in plaintext before hashing. The database stores Argon2id hashes, not plaintext passwords. There is no end-to-end credential protocol, rate limiting, lockout, or multi-factor authentication. The CLI strips leading and trailing whitespace from passwords before encoding them.

The inspected source does not print the raw application request frame or password to standard output. Server log statements report connection and handshake events rather than the payload bytes. This does not make credentials safe from process memory, debugging tools, or server compromise.

### Blocking work and resource exhaustion

Argon2id derivation and SQLite operations are synchronous but are called directly from async application handlers. Password hashing can block the event loop. The application has limited malformed-request handling and no comprehensive request-size, connection-count, timeout, or storage quotas.

## 7. Deployment boundaries

- The server binds to `localhost` on IPv6 port `6969`; the current code is intended for local testing rather than a configured public deployment.
- The client also connects to `localhost:6969`; endpoint configuration and remote certificate/fingerprint provisioning are not implemented.
- The database uses SQLite WAL and should reside on a local filesystem that supports the required shared-memory behavior. It is not designed for concurrent use from a network filesystem.
- The database parent directory must exist before startup.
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

1. Generate server ML-KEM and X25519 keypairs per handshake and review the complete key lifecycle.
2. Implement a transcript-bound handshake confirmation, protocol versioning, and independently verified server identity provisioning.
3. Fix the send/read state machines and derive sender identity from the authenticated session.
4. Add frame-size enforcement, stream/read deadlines, counter-use limits, and a documented AES-GCM nonce-use policy.
5. Harden key-file permissions and rotation; exclude all key directories from distributable archives.
6. Move blocking Argon2id/SQLite operations off the event loop and add rate limits and request quotas.
7. Decide whether messages require at-rest encryption or recipient-only end-to-end encryption.
8. Add automated tests and obtain independent cryptographic and implementation review before handling sensitive data.
