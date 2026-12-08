# Application Layer

This document describes the application protocol carried inside the encrypted transport. It currently covers account registration and login only.

## 1. Division of responsibility

| Concern | Owner |
|---|---|
| Handshake, device identity, encryption, record framing | `TransportServer` / `TransportClient` |
| Opcodes, request parsing, session IDs, dispatch | `EmailServer` / `EmailClient` |
| Password hashing, account and mailbox rows | `EmailDatabase` |

The transport hands the application a `client_identity_token` after the handshake. The application passes that token back to `read_frame()` / `write_frame()` to select the connection. The application does not otherwise use the token.

## 2. Opcodes

Client requests (`shared/application_requests.py`):

| Name | Value |
|---|---|
| `LOGIN` | `0x01` |
| `REGISTER` | `0x02` |

Server responses (`shared/application_responses.py`):

| Name | Value | Payload after opcode |
|---|---|---|
| `AUTH_SUCCESS` | `0x01` | 32-byte session ID |
| `INVALID_CREDS` | `0x02` | none |
| `REGISTRATION_SUCCESS` | `0x03` | 32-byte session ID |
| `EMAIL_TAKEN` | `0x04` | none |

Request and response opcodes are separate namespaces; the same numeric value appears in both.

## 3. Wire format

Each application message is one plaintext frame handed to the record layer:

```text
OPCODE (1) || LEN_EMAIL (1) || EMAIL_ID || LEN_PASSWORD (1) || PASSWORD
```

Length prefixes are single unsigned bytes, so `email_id` and `password` are each at most 255 bytes on the wire (the database layer itself accepts 1–1024). The client checks this before sending. The server parser (`split_data`) reads two length-prefixed fields and returns the remainder as a third value, which is currently ignored.

Responses are `OPCODE` or `OPCODE || SESSION_ID`.

## 4. Flows

### Registration

1. Client sends `REGISTER || email_id || password`.
2. Server calls `EmailDatabase.create_client(email_id, password)`, which hashes the password with Argon2id and creates the client row and its mailbox (`mailbox_id = SHA3-256(email_id)`), returning `mailbox_id`.
3. Server generates a session ID, replies `REGISTRATION_SUCCESS || session_id`, and records the session. The user is logged in immediately.
4. If the email ID exists, `DuplicateClientError` is caught and the server replies `EMAIL_TAKEN`.

### Login

1. Client sends `LOGIN || email_id || password`.
2. Server calls `EmailDatabase.authenticate(email_id, password)`, which returns `mailbox_id` or raises `AuthenticationError`. Unknown account, wrong password, and malformed credentials are indistinguishable to the caller.
3. On success the server replies `AUTH_SUCCESS || session_id`; otherwise `INVALID_CREDS`.

The client's `try_to_login()` / `try_to_register()` return `True` only for the matching success opcode and store `response[1:]` as `session_id`.

## 5. Sessions

```python
session_id = SHA3-256(mailbox_id || password || os.urandom(64))   # 32 bytes
active_sessions[session_id] = Session(mailbox_id)                 # expiry = monotonic() + 86400
```

Current state of this mechanism:

- Sessions are stored in an in-memory dictionary and lost on restart.
- `Session.expiry` is set to 24 hours ahead but never checked, and expired entries are never removed.
- There is no logout, and the dictionary is not tied to a connection or to the transport identity token, so sessions are not cleaned up on disconnect.
- Nothing yet requires a session ID: there are no other requests.
- The password is an input to the hash, but the 64 random bytes provide the unpredictability; the ID is not derivable from the password.

## 6. Server dispatch loop

`EmailServer.handle_client(token)`:

```text
loop:
    frame = read_frame(token)
    if frame is None: continue          # authenticated terminator from the client
    email_id, password, rest = split_data(frame[1:], 2)
    if frame[0] == LOGIN: ...
    if frame[0] == REGISTER: ...
```

Behaviors to be aware of:

- The client follows every data frame with a terminator, so the server's loop sees one `None` per request and skips it.
- Fields are parsed before the opcode is inspected, so an unknown opcode with a well-formed body is silently ignored, and a malformed body raises `ValueError`, which is not caught in the handler.
- Database errors other than `AuthenticationError` (login) and `DuplicateClientError` (registration), for example a `ValidationError` from an empty email ID, are not caught. They propagate out of the handler and the connection is closed.
- `handle_request()` treats `IncompleteReadError` and `ConnectionError` as a normal disconnect and logs it.
- The handler currently runs `print(frame)` for every received frame, which prints the plaintext request including the password to the server's standard output.
- The Argon2id derivation inside `authenticate()` and `create_client()` is synchronous and is called directly from the async handler, so it blocks the event loop for its duration (about 0.2 s at default parameters).

## 7. Client

`EmailClient.parse_and_exec()` reads commands in a loop:

- `register`: prompts for email, password, and confirmation; rejects mismatches or values over 255 bytes; prints `registration successful!` or `email taken.`
- `login`: prompts for email and password; prints `welcome back!` or `incorrect credentials.`
- `quit`: clears the session ID, closes the writer, and exits.

Any other input prints `command wasnt recognised`. There are no commands that use the session after login.