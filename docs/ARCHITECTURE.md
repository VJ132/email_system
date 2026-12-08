# Architecture

## 1. Scope

The repository contains an experimental email system built from three layers: an encrypted transport (post-quantum/classical hybrid handshake and an authenticated record layer), an application layer (account registration and login), and a SQLite storage layer. The executable path is a localhost client/server pair over asynchronous TCP.

It is not yet a complete email service: the server authenticates accounts but does not yet accept, route, store, or serve mail over the network. The storage layer already supports mail storage; it is not yet wired to the application layer.

## 2. Layering

```text
Client                                         Server
------                                         ------
EmailClient   (client/application)             EmailServer      (server/application)
   |  LOGIN / REGISTER                            |  handle_client(identity_token)
   v                                              v
TransportClient (client/transport)             TransportServer  (server/transport)
   |  handshake, write_frame, read_frame          |  handshake, write_frame, read_frame
   |                                              |
   +----------- encrypted TCP stream -------------+
                                                  |
                                                  v
                                               EmailDatabase    (server/database/helpers)
                                                  SQLite + Argon2id
Shared: shared/crypto.py, shared/transport.py (TransportSession),
        shared/application_requests.py, shared/application_responses.py
```

`TransportServer` is constructed with an `app_handler` callback. After a successful handshake it calls `app_handler(client_identity_token)`; the application layer then uses `TransportServer.read_frame()` and `write_frame()` keyed by that token. The transport knows nothing about opcodes, accounts, or mail.

## 3. Components

### Client transport

`src/client/transport/main.py` (`TransportClient`):

- Loads its persistent ML-DSA-65 identity and optional identity token.
- Loads or bootstraps the server's ML-DSA-65 public key (TOFU).
- Registers its public identity on first use or presents its 64-byte identity token on later connections.
- Generates an ephemeral ML-KEM-768 keypair and X25519 keypair per handshake, verifies server signatures, and derives directional session material.
- `write_frame(data)` encrypts one frame and writes it followed by an authenticated stream terminator.
- `read_frame()` reads and authenticates one frame, returning `None` for a terminator.
- `connect()` opens an IPv6 TCP connection to `localhost:6969` and performs the handshake.

### Server transport

`src/server/transport/main.py` (`TransportServer`):

- Loads its persistent ML-DSA-65 identity.
- Sends its public identity key when the client has no stored pin.
- Registers client public identities or resolves a previously assigned identity token from disk.
- Verifies client-signed handshake values and derives the matching directional session material.
- Holds one `TransportSession` per client identity token in `connections`.
- `read_frame(token)` / `write_frame(data, token)` implement the record layer. The server's `write_frame` does not append a terminator.
- `handle_request()` runs the handshake, calls the application handler, and removes the session when the handler exits (without deleting a newer session registered under the same token).

### Client application

`src/client/application/main.py` (`EmailClient`) provides an interactive prompt with `register`, `login`, and `quit`. It sends the request frame, reads one response frame, and stores the returned session ID in `self.session_id`. Passwords are read with `getpass`.

### Server application

`src/server/application/main.py` (`EmailServer`) owns a `TransportServer` and an `EmailDatabase`, parses each request, calls `authenticate()` or `create_client()`, generates a session ID, records it in `active_sessions`, and replies. It is also the server entry point and starts the listener on `localhost:6969` (IPv6). See [APPLICATION_LAYER.md](APPLICATION_LAYER.md).

### Database

`src/server/database/helpers/main.py` (`EmailDatabase`) is a synchronous, storage-only SQLite layer. See [DATABASE_API.md](DATABASE_API.md).

### Shared modules

- `shared/crypto.py`: ephemeral ML-KEM-768 and X25519 key generation, persistent ML-DSA-65 identity loading or generation, AES-256-GCM frame encryption/decryption, HMAC-SHA3-256 generation/verification, small file helpers.
- `shared/transport.py`: `TransportSession`, the per-connection container for the reader, writer, directional AES keys, HMAC keys, and counters. Counter state lives here, so it persists across calls on one connection.
- `shared/application_requests.py` and `shared/application_responses.py`: one-byte opcodes.

## 4. Key lifetimes

| Material                                 | Lifetime                   | Purpose                                              |
| ---------------------------------------- | -------------------------- | ---------------------------------------------------- |
| Client ML-DSA-65 keypair                 | Persistent                 | Client handshake identity                            |
| Server ML-DSA-65 keypair                 | Persistent                 | Server handshake identity and identity-token signing |
| Client's pinned server ML-DSA public key | Persistent at client       | TOFU server identity continuity                      |
| Client identity token                    | Persistent at client       | Identifies a previously registered client key        |
| Client ML-KEM-768 keypair                | Per handshake              | Receives the server's KEM contribution               |
| Server ML-KEM-768 keypair                | Per server process (see note) | Receives the client's KEM contribution            |
| Client X25519 keypair                    | Per handshake              | Ephemeral classical shared-secret contribution       |
| Server X25519 keypair                    | Per server process (see note) | Classical shared-secret contribution              |
| AES/HMAC keys and counters               | Per session, per direction | Protect records in each direction                    |
| Application session ID                   | Server memory, nominal 24 h | Issued after login/registration (not yet enforced)  |

`fetch_self_keys()` generates fresh ML-KEM and X25519 keypairs whenever it is called. It loads the ML-DSA private seed from the local key directory or generates a persistent identity if the seed is unavailable. As of the latest commit, `TransportServer.__init__` calls it once, so the server's ML-KEM-768 and X25519 keypairs are generated once per server process and reused for every client handshake until the server restarts. Earlier revisions generated them inside the per-connection handshake. Client keypairs are still generated per connection. The handshake documentation describes the per-handshake design; see [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) and [THREAT_MODEL.md](THREAT_MODEL.md).

## 5. Two kinds of identity

- **Transport identity** (device): an ML-DSA public key mapped to a 64-byte identity token. On registration the server computes SHA3-512 over the client public key concatenated with 64 random bytes, signs the result with context `SERVER ASSIGNED IDENTITY TOKEN`, and stores the public key at `keys/clients/<token hex>/mldsa_public.key`. The client stores the token in `keys/self/identity_token.key`. The server reads the key file from disk on each reconnect; there is no in-memory key cache.
- **Application identity** (account): an `email_id` and password verified by `EmailDatabase`. The result is a `mailbox_id` (SHA3-256 of `email_id`) and a session ID.

No table or check yet links one to the other: any registered device can log in to any account, and one device can use several accounts.

## 6. Connection and message flow

1. The client opens an IPv6 TCP stream to `localhost:6969`.
2. The client and server perform the identity/bootstrap exchange.
3. They exchange signed ML-KEM public keys and signed handshake values.
4. They calculate two independent ML-KEM shared secrets and one common X25519 shared secret.
5. They derive matching directional key material and create a `TransportSession` on each side.
6. The server calls `EmailServer.handle_client(token)`, which loops reading frames.
7. The client sends a `LOGIN` or `REGISTER` frame (one data frame plus a terminator).
8. The server authenticates or creates the account, creates a session ID, and replies with one data frame.
9. The loop continues until the client disconnects (`quit`) or an exception ends the handler.

## 7. Source layout

```text
email_system/
├── README.md
├── diagrams/email_system_protocol.excalidraw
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
    │   └── transport/main.py
    ├── server/
    │   ├── application/main.py
    │   ├── transport/main.py
    │   └── database/
    │       ├── helpers/main.py
    │       └── storage/email_system.db
    └── shared/
        ├── application_requests.py
        ├── application_responses.py
        ├── crypto.py
        └── transport.py
```
