# Architecture

## 1. Scope

The repository contains an experimental client/server email-system prototype. It has a custom encrypted transport, an application protocol, and a SQLite storage layer. The client currently supports account registration, login, message submission to another local account, mailbox-header listing, and message-body retrieval.

The server listens on all IPv6 interfaces (`::`) on port 6969. The current implementation is a single-server application: it does not use SMTP, communicate with external mail servers, or route messages between separate server instances. It is not end-to-end encrypted because the server decrypts transport frames before storing message-body frames.

## 2. Layering

```text
Client                                              Server
------                                              ------
EmailClient                                         EmailServer
  interactive CLI                                     request dispatch
  register / login / send / list / read                sessions / mailbox operations
       |                                                    |
       v                                                    v
TransportClient                                      TransportServer
  identity bootstrap                                    identity registry
  handshake                                             handshake
  record read/write                                     record read/write
       |                                                    |
       +------------- encrypted TCP stream ----------------+
                                                            |
                                                            v
                                                       EmailDatabase
                                                         SQLite (aiosqlite)
                                                         Argon2id
                                                         email_frames
```

Shared code in `src/shared/` contains the request and response opcodes, `TransportSession`, and cryptographic helpers.

`TransportServer` is constructed with the application handler. Once the handshake succeeds, it calls `EmailServer.handle_client(client_identity_token)`. The application uses the identity token to select the transport connection when calling `read_frame()`, `write_frame()`, or `end_stream()`. The transport does not parse email commands.

## 3. Components

### Client application

`src/client/application/main.py` defines `EmailClient`:

- `register` prompts for an email ID, password, and confirmation.
- `login` prompts for an email ID and password.
- `send` submits a recipient ID, subject, and text body.
- `list` requests completed mailbox metadata and incrementally parses records across transport frames.
- `read [n]` requests the body for a mailbox sequence number.
- `quit` clears the local session fields and closes the TCP writer.

`send` validates the recipient and subject lengths, then follows the response sequence described in [APPLICATION_LAYER.md](APPLICATION_LAYER.md). It splits the encoded body into frames of at most `MAX_DATA_BYTES_PER_FRAME` bytes.

Passwords are entered through `getpass`, but the current CLI calls `.strip()` before encoding them. That removes leading and trailing whitespace from passwords.

### Server application

`src/server/application/main.py` defines `EmailServer` and `Session`:

- Owns the application request loop and application-session dictionary.
- Handles `LOGIN`, `REGISTER`, `SEND_EMAIL`, `FETCH_HEADERS`, and `READ_EMAIL`.
- Maps authenticated session IDs to mailbox IDs.
- Checks that the sender ID in a send request belongs to the session's mailbox.
- Stores received message metadata and body frames in `EmailDatabase`.
- Serializes mailbox metadata for the `list` command.
- Retrieves a message's stored frames for `read`.

The server's session expiry is based on `time.monotonic()` and is checked lazily when a send, list, or read request arrives.

### Client transport

`src/client/transport/main.py` defines `TransportClient`:

- Loads the client's persistent ML-DSA-65 identity key and optional device identity token.
- Loads or bootstraps the server's ML-DSA-65 public-key pin (TOFU).
- Registers the client public key on first use, or presents its stored token on later connections.
- Reads the server's 32-byte `handshake_ctx` first and includes it in every signature and key derivation.
- Generates a fresh ML-KEM-768 keypair and X25519 keypair when establishing each connection.
- Verifies signed server handshake messages and derives directional record keys.
- Provides `write_frame()`, `read_frame()`, and `end_stream()`.
- Connects to a hard-coded IPv6 address on port 6969.

### Server transport

`src/server/transport/main.py` defines `TransportServer`:

- Loads the persistent server ML-DSA-65 identity key and generates fresh ML-KEM-768 and X25519 keypairs at the start of each handshake.
- Sends a fresh 32-byte `handshake_ctx` before anything else; it is included in every signature and key derivation.
- Sends the server public key when the client has no pin.
- Registers client public keys or resolves a stored client identity token. A new token is `SHA3-512(client_MLDSA_public_key)`.
- Verifies signed client handshake messages and derives record keys.
- Stores a `TransportSession` in `connections`, indexed by the 64-byte client identity token.
- Calls the application handler after a successful handshake and removes the connection entry when the handler exits, provided the entry still refers to that writer.

**Key lifetime:** `establish_symmetric_keys()` calls `fetch_self_keys()` in a worker thread at the start of every handshake. The server ML-KEM-768 and X25519 keypairs it returns are local to that call and are not reused for later connections.

One client directory holds one device identity, so one token corresponds to one running client. A second concurrent connection presenting the same token (for example a second instance started from the same client directory) overwrites the existing `connections[token]` entry, and the older connection then fails. The design does not support concurrent connections under one device identity.

### Database

`src/server/database/helpers/main.py` defines `EmailDatabase`, an asyncio SQLite wrapper built on `aiosqlite`:

- Account registration and password authentication use Argon2id, run in a worker thread.
- Each account receives one mailbox whose ID is `SHA3-256(email_id)`.
- Each mailbox has a monotonically allocated sequence number.
- Message metadata is stored in `emails`.
- Every received body frame is stored as a separate row in `email_frames`.
- Completed message frames can be read incrementally, one frame at a time.

The application uses the database for registration, login, message submission, listing, and retrieval. `mark_email_sent()` exists in the database API but is not called by the current application.

### Shared modules

| Module | Responsibility |
|---|---|
| `shared/crypto.py` | ML-KEM, ML-DSA, and X25519 key loading/generation; AES-GCM; HMAC; key-file helpers |
| `shared/transport.py` | Per-connection reader/writer, directional AES/HMAC keys, and counters |
| `shared/application_requests.py` | One-byte client request opcodes |
| `shared/application_responses.py` | One-byte server response opcodes |

## 4. Identity and key lifetimes

| Material | Current lifetime | Purpose |
|---|---|---|
| Client ML-DSA-65 keypair | Persistent on client | Client device identity and handshake signatures |
| Server ML-DSA-65 keypair | Persistent on server | Server identity and identity-token signatures |
| Pinned server ML-DSA public key | Persistent on client | TOFU server-key continuity |
| Client identity token | Persistent on client; 64 bytes (`SHA3-512` of the client public key) | Looks up the registered client public key on the server |
| Client ML-KEM-768 keypair | Per client connection | Receives the server-to-client KEM contribution |
| Client X25519 keypair | Per client connection | Classical shared-secret contribution |
| Server ML-KEM-768 keypair | Per handshake | Receives the client-to-server KEM contribution |
| Server X25519 keypair | Per handshake | Classical shared-secret contribution |
| Handshake binding value | Per handshake; 32 bytes | Chosen by the server and bound into every signature and HKDF derivation |
| AES/HMAC keys and counters | Per transport connection, per direction | Protect records |
| Application session | In-memory, nominally 24 hours | Authorizes mailbox operations |

There are two distinct identities:

- **Transport/device identity:** an ML-DSA public key associated with a 64-byte token. The server stores the public key under `src/server/keys/clients/<token hex>/mldsa_public.key`.
- **Application/account identity:** an email ID and password. The database maps the email ID to a mailbox ID, and the application session stores that mailbox ID.

The server does not currently bind a transport identity to an application account. A device identity can authenticate to multiple accounts, and an account can be accessed through multiple device identities.

## 5. Application request flow

### Registration and login

1. The client sends a `REGISTER` or `LOGIN` request containing a length-prefixed email ID and password.
2. The server creates the account/mailbox or authenticates the credentials using the database.
3. On success, the server generates a 32-byte application session ID, stores the session in memory, and returns it to the client.

### Message submission

1. The client sends `SEND_EMAIL || session_id`.
2. The server validates the session and returns `SESSION_VALIDATED` or `SESSION_EXPIRED`.
3. The client sends a metadata frame containing recipient ID, sender ID, and subject.
4. The server compares the sender ID's mailbox with the session's mailbox and returns `FROM_ID_VALIDATED`, or `INVALID_FROM_ID` and stops.
5. The server resolves the recipient mailbox and creates an incomplete email metadata row. If the recipient does not exist it returns `NON_EXISTENT_PEER` and stops.
6. Otherwise the server returns `SEND_EMAIL_BODY` and receives body frames until an authenticated stream terminator arrives.
7. Each body frame is stored separately. The server marks the email completed after the terminator.

The server sends no confirmation after step 7, and an upload interrupted before the terminator leaves an incomplete record; see [APPLICATION_LAYER.md](APPLICATION_LAYER.md).

### Header listing

1. The client sends `FETCH_HEADERS || session_id`.
2. The server validates the session and returns `SESSION_VALIDATED`.
3. The server serializes up to 50 completed email metadata records, packs the bytes into transport frames, and ends the stream with an authenticated terminator.
4. The client reconstructs records incrementally across frame boundaries.

### Message retrieval

1. The client sends `READ_EMAIL || session_id || sequence_text`.
2. The server validates the session and returns `SESSION_VALIDATED`.
3. The server looks up the sequence. If it is invalid or not found, it returns `INVALID_SEQUENCE_NUMBER` and stops.
4. Otherwise it returns `STREAMING_EMAIL_BODY`, a display header, then stored body frames in order, followed by a stream terminator.

The lookup does not check whether the email is finalized, so reading an in-flight or abandoned email fails after the streaming status has been sent. See [APPLICATION_LAYER.md](APPLICATION_LAYER.md).

## 6. Storage and runtime boundaries

The database layer is asynchronous. The application awaits `EmailDatabase` methods directly. SQLite access goes through `aiosqlite`, which runs the `sqlite3` module on a background thread behind one connection guarded by an `asyncio.Lock`, and Argon2id derivation runs through `asyncio.to_thread`. Neither blocks the event loop directly.

`EmailServer` and `TransportServer` each construct an `EmailDatabase` pointing to the same file. The transport instance is only used for a `close()` call after each connection; the application owns the database operations. The application's instance is never closed, which can keep the server process alive after Ctrl-C.

The database path is `src/server/database/storage/email_system.db`. The parent `storage` directory must exist before the first request; the database class does not create missing parent directories.

## 7. Source layout

```text
email_system/
├── README.md
├── diagrams/email_system_protocol.excalidraw
├── docs/
└── src/
    ├── client/
    │   ├── application/main.py
    │   ├── transport/main.py
    │   └── keys/
    ├── server/
    │   ├── application/main.py
    │   ├── transport/main.py
    │   ├── database/
    │   │   ├── helpers/main.py
    │   │   └── storage/
    │   └── keys/
    └── shared/
        ├── application_requests.py
        ├── application_responses.py
        ├── crypto.py
        └── transport.py
```
