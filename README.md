# email_system

An experimental client/server email-system prototype built around a custom hybrid post-quantum/classical encrypted transport, a request/response application protocol, and SQLite-backed mailbox storage.

> **Status:** Experimental prototype. The source implements account registration, login, local message submission, mailbox-header listing, and message-body retrieval. The custom cryptographic protocol and application have not been formally verified or independently security-audited. Do not use this project to protect real credentials, private email, or other sensitive traffic.

## Current functionality

The server accepts clients over an IPv6 TCP listener bound to all interfaces (`::`) on port 6969. After the transport handshake, the interactive client supports:

| Command    | Behavior                                                                                                                            |
| ---------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| `register` | Creates an account and mailbox, then creates an application session.                                                                |
| `login`    | Authenticates an existing account and creates an application session.                                                               |
| `send`     | Submits a message to another account on the same server. The server stores its metadata and body frames in the recipient's mailbox. |
| `list`     | Lists up to 50 completed messages in the logged-in mailbox, newest first.                                                           |
| `read [n]` | Requests the body of the mailbox message with sequence number `n`.                                                                  |
| `quit`     | Closes the client connection.                                                                                                       |

This is not an SMTP implementation. It does not communicate with external mail servers, route mail between servers, or provide standards-based email interoperability. It is also **not end-to-end encrypted**: the server decrypts incoming transport records and stores the resulting message-body bytes in SQLite.

Some current application paths have known issues. In particular, a malformed `SEND_EMAIL` metadata frame or a database error closes the connection instead of returning an error, an interrupted upload leaves an incomplete record, and the server's Ctrl-C shutdown does not complete on Python 3.12. See [IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md) and [APPLICATION_LAYER.md](docs/APPLICATION_LAYER.md).

## Architecture

The project is divided into three main layers:

| Layer       | Client                           | Server                                | Responsibility                                                                                 |
| ----------- | -------------------------------- | ------------------------------------- | ---------------------------------------------------------------------------------------------- |
| Application | `src/client/application/main.py` | `src/server/application/main.py`      | CLI, request opcodes, login/registration, in-memory sessions, send/list/read flows             |
| Transport   | `src/client/transport/main.py`   | `src/server/transport/main.py`        | Identity bootstrap, handshake, directional keys, authenticated frame I/O                       |
| Storage     | —                                | `src/server/database/helpers/main.py` | Accounts, mailboxes, message metadata, frame-by-frame body storage (asynchronous, `aiosqlite`) |

Shared definitions and cryptographic helpers live in `src/shared/`.

## Cryptographic components

| Component           | Use in the current implementation                                                          |
| ------------------- | ------------------------------------------------------------------------------------------ |
| ML-KEM-768          | Two KEM exchanges establish separate client-to-server and server-to-client shared secrets. |
| X25519              | A classical Diffie–Hellman contribution is combined with each directional KEM secret.      |
| ML-DSA-65           | Persistent device-identity keys sign handshake public keys and handshake-value payloads.   |
| HKDF-SHA3-256       | Derives 32-byte directional AES-GCM keys.                                                  |
| HKDF-SHA3-512       | Derives directional HMAC keys and 64-byte initial record counters.                         |
| AES-256-GCM         | Encrypts each data-frame payload and authenticates the record counter as AAD.              |
| HMAC-SHA3-256       | Authenticates the three-byte record header together with the directional counter.          |
| Argon2id            | Derives password hashes stored by the SQLite database.                                     |
| SHA3-256 / SHA3-512 | Derives mailbox IDs and client device identity tokens, respectively.                       |

The client and server use separate sending and receiving AES keys, HMAC keys, and counters. Both sides generate fresh ML-KEM and X25519 keypairs for every handshake. The server also sends a fresh 32-byte `handshake_ctx` at the start of each connection and both sides include it in every signature and HKDF derivation, which prevents a recorded handshake from being replayed. See [CRYPTOGRAPHIC_HANDSHAKE.md](docs/CRYPTOGRAPHIC_HANDSHAKE.md) and [THREAT_MODEL.md](docs/THREAT_MODEL.md).

## High-level connection flow

1. The server sends a fresh 32-byte `handshake_ctx`. The client loads its persistent ML-DSA device key and checks whether it has a pinned server ML-DSA public key.
2. On first contact, the server sends its public key and the client stores it using Trust On First Use (TOFU). This first-contact key is not independently authenticated by the exchange itself.
3. The client registers its ML-DSA public key or presents its previously assigned 64-byte device identity token.
4. The client and server exchange ML-KEM public keys signed by their respective ML-DSA identities. Every signature covers `handshake_ctx`.
5. The server sends a KEM ciphertext, an X25519 public key, and a salt; the client verifies the signature and decapsulates the KEM ciphertext.
6. The client sends its corresponding KEM ciphertext, X25519 public key, and salt; the server verifies and decapsulates them.
7. Both sides derive directional AES-GCM keys, HMAC keys, and counters using HKDF, with `handshake_ctx` in every `info` string.
8. The application protocol runs inside encrypted records. Registration/login establish account sessions; send/list/read use those sessions to access mailboxes on the same server.

The transport device identity and application account identity are distinct. A device identity is not currently bound to a particular email account.

## Protocol diagram

The editable [Excalidraw diagram](diagrams/email_system_protocol.excalidraw) describes the transport handshake and record flow. It has not been updated for `handshake_ctx` and does not document every application request/response exchange.

## Repository layout

```text
email_system/
├── README.md
├── diagrams/
│   └── email_system_protocol.excalidraw
├── docs/
│   ├── APPLICATION_LAYER.md
│   ├── ARCHITECTURE.md
│   ├── CRYPTOGRAPHIC_HANDSHAKE.md
│   ├── DATABASE_API.md
│   ├── IMPLEMENTATION_STATUS.md
│   ├── RECORD_LAYER.md
│   └── THREAT_MODEL.md
└── src/
    ├── client/
    │   ├── application/main.py
    │   ├── transport/main.py
    │   └── keys/                  # local identity and server-pin files; do not distribute
    ├── server/
    │   ├── application/main.py
    │   ├── transport/main.py
    │   ├── database/
    │   │   ├── helpers/main.py
    │   │   └── storage/           # create this directory before starting the server
    │   └── keys/                  # local identity and registered-device keys; do not distribute
    └── shared/
        ├── application_requests.py
        ├── application_responses.py
        ├── crypto.py
        └── transport.py
```

## Requirements and setup

The source requires Python 3.12 or newer (it uses f-strings that reuse the enclosing quote character), `asyncio`, `aiosqlite`, and `cryptography`. Install a `cryptography` release that provides the ML-KEM, ML-DSA, X25519, AES-GCM, HKDF, and Argon2id APIs imported by the source:

```bash
python -m pip install --upgrade cryptography aiosqlite
```

The repository does not currently include a dependency lockfile or packaging metadata. Confirm the installed `cryptography` build exposes `cryptography.hazmat.primitives.asymmetric.mlkem`, `mldsa`, and `cryptography.hazmat.primitives.kdf.argon2.Argon2id` before running the application.

Create the directories used by the key and database helpers. The application does not create all of these parent directories automatically:

```bash
mkdir -p src/client/keys/self src/client/keys/server
mkdir -p src/server/keys/self src/server/keys/clients
mkdir -p src/server/database/storage
```

The first run creates persistent ML-DSA identity keys when the expected private seed file is unavailable. The client also stores its server public-key pin and assigned identity token. Keep these files local and private. Do not include `keys/` directories in public source archives; rotate the keys if a real private key or identity token has been exposed.

## Run

Start the server first, then start the client in separate terminals:

```bash
cd src
python -m server.application.main
```

```bash
cd src
python -m client.application.main
```

The server listens on all IPv6 interfaces on port `6969`, and the client connects to a hard-coded IPv6 address on the same port. Edit the address in `connect()` in `src/client/transport/main.py` to point the client at your server.

## Tests

The wire protocol (handshake and record layer) has a test suite in `tests/`. Run it from the repository root:

```bash
python tests/main.py
```

See [tests/TESTS.md](tests/TESTS.md) for what each test checks and the latest results.

## Documentation

- [Architecture](docs/ARCHITECTURE.md) — layers, components, identities, and request flow.
- [Application layer](docs/APPLICATION_LAYER.md) — opcodes, request/response formats, sessions, and current application limitations.
- [Cryptographic handshake](docs/CRYPTOGRAPHIC_HANDSHAKE.md) — identity bootstrap, signed handshake messages, KEM roles, X25519, and HKDF derivations.
- [Record layer](docs/RECORD_LAYER.md) — record wire format, counters, HMAC, AES-GCM, and stream terminators.
- [Database API](docs/DATABASE_API.md) — SQLite schema, password hashing, transactions, and frame-streaming API.
- [Threat model](docs/THREAT_MODEL.md) — security goals, trust boundaries, implemented controls, and limitations.
- [Implementation status](docs/IMPLEMENTATION_STATUS.md) — current source behavior, known issues, and remaining work.

## Security position

The use of standardized cryptographic primitives does not establish the security of a custom protocol assembled from them. The handshake lacks transcript-bound key confirmation, the server key is initially trusted through TOFU, and the record protocol has no explicit counter-exhaustion or deterministic nonce policy. The application also stores message bodies in plaintext at rest and has error-handling and upload-cleanup issues documented in the threat model. This project is for experimentation and learning, not production use.
