# email_system

An independently developed experimental email-system project with a custom hybrid post-quantum/classical encrypted transport, a SQLite-backed storage layer, and an application layer that currently supports account registration and login.

> **Status:** Experimental. The implementation is intended for cryptographic engineering and protocol experimentation. It has not been formally verified or independently security-audited and should not be used as a production secure transport or as a replacement for TLS.

## Current scope

The project is organised in three layers on each side of the connection:

| Layer | Client | Server | Responsibility |
|---|---|---|---|
| Application | `src/client/application/main.py` | `src/server/application/main.py` | Interactive CLI, `LOGIN` / `REGISTER` requests, application sessions |
| Transport | `src/client/transport/main.py` | `src/server/transport/main.py` | Handshake, peer identity, framed encrypted I/O |
| Storage | — | `src/server/database/helpers/main.py` | SQLite accounts, mailboxes, emails, per-frame email storage (Argon2id) |

Shared code lives in `src/shared/`: cryptographic helpers, the per-connection `TransportSession` state object, and the application request/response opcodes.

**What works today:** a client can connect, complete the post-quantum handshake, register a new account (`register`), and log in (`login`). The server verifies credentials against the database and returns a 32-byte session ID.

**What does not exist yet:** sending, receiving, listing, or reading mail over the network. The database module already supports emails stored as one row per transport frame, but the application layer does not call those functions yet. Session IDs are issued but not yet used to authorise anything. See [IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md).

## Cryptographic components

| Component | Role |
|---|---|
| ML-KEM-768 | Post-quantum key encapsulation; one independent shared secret is established in each direction |
| X25519 | Ephemeral classical Diffie–Hellman contribution shared by both directions |
| ML-DSA-65 | Persistent signing identity used to authenticate handshake messages |
| HKDF-SHA3-256 | Derives directional 32-byte AES-GCM traffic keys |
| HKDF-SHA3-512 | Derives directional HMAC keys and 64-byte initial counters |
| AES-256-GCM | Encrypts and authenticates each data-frame payload |
| HMAC-SHA3-256 | Authenticates the frame header together with its sequence counter |
| Argon2id | Hashes account passwords at rest (database layer) |
| SHA3-256 | Derives `mailbox_id` from `email_id`; builds application session IDs |

The client-to-server and server-to-client paths use separate AES keys, HMAC keys, and counters. The directional key schedule is described in [CRYPTOGRAPHIC_HANDSHAKE.md](docs/CRYPTOGRAPHIC_HANDSHAKE.md).

## Connection flow

1. The client loads or bootstraps the server's ML-DSA-65 public key using Trust On First Use (TOFU).
2. The client authenticates its **device identity** with its existing identity token, or registers its ML-DSA-65 public key and receives a server-signed token.
3. The client and server exchange ML-KEM-768 public keys, each signed by the sender's ML-DSA identity.
4. The server encapsulates to the client's ML-KEM public key and sends the ciphertext, its ephemeral X25519 public key, a 16-byte salt, and an ML-DSA signature.
5. The client decapsulates the ciphertext, computes the X25519 shared secret, then encapsulates to the server's ML-KEM public key and sends its corresponding signed values.
6. Both endpoints derive matching directional AES keys, HMAC keys, and initial counters with HKDF.
7. The application layer takes over: the client sends `LOGIN` or `REGISTER` (email ID and password) inside an encrypted frame; the server answers with a status byte and, on success, a session ID.

The transport identity (step 2) identifies a device key pair. The application login (step 7) identifies an account. They are currently independent; see [APPLICATION_LAYER.md](docs/APPLICATION_LAYER.md).

See [CRYPTOGRAPHIC_HANDSHAKE.md](docs/CRYPTOGRAPHIC_HANDSHAKE.md) and [RECORD_LAYER.md](docs/RECORD_LAYER.md) for the protocol details.

## Protocol diagram

The editable architecture and protocol-flow diagram is [email_system_protocol.excalidraw](diagrams/email_system_protocol.excalidraw). Open it at [Excalidraw](https://excalidraw.com) using **Open** or **Load**. The diagram describes the transport handshake and record layer; it does not yet show the application layer.

## Repository layout

```text
email_system/
├── README.md
├── diagrams/email_system_protocol.excalidraw
├── docs/
└── src/
    ├── client/
    │   ├── application/main.py      # EmailClient, interactive CLI
    │   └── transport/main.py        # TransportClient
    ├── server/
    │   ├── application/main.py      # EmailServer, sessions, entry point
    │   ├── transport/main.py        # TransportServer
    │   └── database/
    │       ├── helpers/main.py      # EmailDatabase
    │       └── storage/             # SQLite file
    └── shared/
        ├── crypto.py                # AES-GCM, HMAC, key loading
        ├── transport.py             # TransportSession
        ├── application_requests.py  # LOGIN / REGISTER opcodes
        └── application_responses.py # status opcodes
```

## Repository documentation

- [Architecture](docs/ARCHITECTURE.md) — layers, components, identity state, connection lifecycle.
- [Application layer](docs/APPLICATION_LAYER.md) — login/registration wire format, sessions, server dispatch.
- [Cryptographic handshake](docs/CRYPTOGRAPHIC_HANDSHAKE.md) — identity registration, signed handshake payloads, KEM roles, X25519, and exact HKDF derivations.
- [Record layer](docs/RECORD_LAYER.md) — wire format, counters, HMAC, AES-GCM, and terminators.
- [Database API](docs/DATABASE_API.md) — schema, Argon2id parameters, frame storage, public API.
- [Threat model](docs/THREAT_MODEL.md) — assets, assumptions, trust boundaries, protections, and limitations.
- [Implementation status](docs/IMPLEMENTATION_STATUS.md) — source-visible behavior and remaining engineering work.

## Development environment

The code is Python and uses `asyncio` TCP streams, the standard-library `sqlite3`, and the `cryptography` package. The installed `cryptography` release must expose the ML-KEM, ML-DSA, and Argon2id APIs. `src/shared/crypto.py` imports:

```python
from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa, x25519
```

and the database layer uses `cryptography.hazmat.primitives.kdf.argon2.Argon2id` (`cryptography>=44`; the database documentation was tested with 50.0.2).

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade cryptography
```

### Key directories

Key directories are resolved relative to each endpoint's package and are git-ignored (`keys/`). Create them before the first run, because the key helpers write into them but do not create them:

```bash
mkdir -p src/client/keys/self src/client/keys/server
mkdir -p src/server/keys/self src/server/keys/clients
```

On first start each side generates its ML-DSA identity (a warning is printed).

### Running

Imports are rooted at `src/`, so run both endpoints as modules from that directory. Start the server first; it listens on `localhost:6969` using IPv6, so the host must support IPv6 loopback.

```bash
cd src
python -m server.application.main     # terminal 1
python -m client.application.main     # terminal 2
```

Client commands: `register`, `login`, `quit`. Email IDs and passwords are limited to 255 bytes by the one-byte length prefix.

## Security note

The use of standardized cryptographic primitives does not by itself establish the security of a protocol composed from them. The handshake, identity bootstrap, key schedule, record state machine, nonce lifecycle, application sessions, and operational key storage all require careful review. Do not use this prototype to protect real email, real credentials, or other sensitive traffic.

Note that the current server prints each received application frame to standard output for debugging, which includes plaintext passwords; see [THREAT_MODEL.md](docs/THREAT_MODEL.md).
