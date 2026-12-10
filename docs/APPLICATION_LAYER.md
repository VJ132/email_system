# Application Layer

This document describes the application protocol carried inside the encrypted transport. The current client exposes registration, login, message submission, mailbox-header listing, and message-body retrieval.

> The protocol is experimental. The known send/read state-machine issues below mean that the CLI flows should not be treated as production-ready.

## 1. Division of responsibility

| Concern | Owner |
|---|---|
| Identity bootstrap, handshake, encryption, record framing | `TransportServer` / `TransportClient` |
| Request opcodes, parsing, sessions, application dispatch | `EmailServer` / `EmailClient` |
| Password hashing, accounts, mailboxes, message metadata, body frames | `EmailDatabase` |

After the transport handshake, the server calls `EmailServer.handle_client(client_identity_token)`. The application passes that token to transport read/write methods to select the connection. The device identity token is not used as the application account identity; application requests use a separate session ID.

## 2. Opcodes

### Client requests

Defined in `src/shared/application_requests.py`:

| Name | Value | Purpose |
|---|---:|---|
| `LOGIN` | `0x01` | Authenticate an account |
| `REGISTER` | `0x02` | Create an account and mailbox |
| `SEND_EMAIL` | `0x03` | Begin submitting a message |
| `FETCH_HEADERS` | `0x04` | List completed message metadata |
| `READ_EMAIL` | `0x05` | Retrieve a message body by mailbox sequence |

### Server responses

Defined in `src/shared/application_responses.py`:

| Name | Value | Payload after response byte | Purpose |
|---|---:|---|---|
| `AUTH_SUCCESS` | `0x01` | 32-byte session ID | Login succeeded |
| `INVALID_CREDS` | `0x02` | none | Login failed |
| `REGISTRATION_SUCCESS` | `0x03` | 32-byte session ID | Registration succeeded |
| `EMAIL_TAKEN` | `0x04` | none | Account ID already exists |
| `SESSION_VALIDATED` | `0x05` | none | Session accepted for the requested operation |
| `SESSION_EXPIRED` | `0x06` | none | Session missing or expired |
| `SEND_EMAIL_BODY` | `0x07` | none | Server is ready to receive message-body frames |
| `NON_EXISTENT_PEER` | `0x08` | none | Recipient account/mailbox was not found |
| `STREAMING_EMAIL_BODY` | `0x09` | none | Read operation is entering its stream response |
| `INVALID_SEQUENCE_NUMBER` | `0x0A` | none | Requested mailbox sequence was not found or could not be parsed |

Request and response opcodes are separate namespaces, so the same numeric value can have a different meaning depending on direction.

## 3. Common encoding conventions

- Integer lengths and sequence numbers are unsigned, big-endian values unless noted otherwise.
- `email_id`, password, sender ID, and subject are byte strings. The CLI encodes user-entered values with UTF-8/default `.encode()`.
- The initial request opcode is one byte.
- Each `write_frame()` call carries one application payload inside one encrypted transport record. A transport stream terminator is sent only when the application explicitly calls `end_stream()`.

`EmailServer.split_data(frame, split_count)` reads `split_count` one-byte-length-prefixed fields and returns those fields followed by the remaining bytes. It raises `ValueError` for missing length headers or incomplete fields.

## 4. Registration and login

### Request format

Both requests use:

```text
OPCODE (1)
|| EMAIL_ID_LENGTH (1)
|| EMAIL_ID (variable)
|| PASSWORD_LENGTH (1)
|| PASSWORD (variable)
```

The client limits both fields to 255 bytes because each length prefix is one byte. The database API itself accepts up to 1,024 bytes, but those larger values cannot be represented by this application request format.

### Registration flow

1. The client sends `REGISTER` followed by the two length-prefixed fields.
2. The server calls `EmailDatabase.create_client(email_id, password)`.
3. The database derives an Argon2id password hash, creates the client row, and creates its mailbox (`mailbox_id = SHA3-256(email_id)`) in one transaction.
4. The server generates a 32-byte application session ID, stores it in memory, and returns `REGISTRATION_SUCCESS || session_id`.
5. If the account already exists, the server returns `EMAIL_TAKEN`.

Successful registration logs the client in immediately.

### Login flow

1. The client sends `LOGIN` followed by the two length-prefixed fields.
2. The server calls `EmailDatabase.authenticate(email_id, password)`.
3. On success, the server creates an application session and returns `AUTH_SUCCESS || session_id`.
4. On failure, the server returns `INVALID_CREDS`.

The database returns the same `AuthenticationError` message for unknown accounts, incorrect passwords, and malformed credentials. The database performs a dummy Argon2id derivation when the account does not exist to reduce account-enumeration timing differences.

## 5. Application sessions

The server generates session IDs as:

```python
session_id = SHA3-256(mailbox_id || password || os.urandom(64))
```

The result is 32 bytes. The session is stored as:

```python
active_sessions[session_id] = Session(mailbox_id)
```

`Session.expiry` is initialized to `time.monotonic() + 86400` (24 hours). `validate_session_expiry()` is called for `SEND_EMAIL`, `FETCH_HEADERS`, and `READ_EMAIL`. It rejects absent or expired IDs and removes an expired entry from the dictionary.

Current session limitations:

- Sessions exist only in server memory and disappear on server restart.
- There is no explicit logout request; the client only clears its local fields when quitting.
- A session is not bound to the device identity token, TCP connection, or source address.
- Sessions are not removed when the transport disconnects; absent/expired sessions are only cleaned up when validated.
- The application has no refresh mechanism.

## 6. Message submission (`SEND_EMAIL`)

### Initial request

The client sends:

```text
SEND_EMAIL (1 byte) || SESSION_ID (32 bytes)
```

The server validates the session and responds with `SESSION_VALIDATED` or `SESSION_EXPIRED`.

### Metadata frame

After session validation, the client sends a second frame:

```text
RECIPIENT_LENGTH (1)
|| RECIPIENT_ID (variable)
|| SENDER_LENGTH (1)
|| SENDER_ID (variable)
|| SUBJECT_LENGTH (2, big-endian)
|| SUBJECT (variable)
```

The CLI checks the recipient ID length against 255 bytes and the subject length against 65,535 bytes. The database has a smaller maximum subject length of 4,096 bytes; a larger subject may therefore fail at the database boundary.

The server resolves the recipient mailbox using the recipient ID, creates an incomplete email row in that mailbox, and responds with `SEND_EMAIL_BODY`. It stores the provided sender ID and subject as metadata.

**Authorization limitation:** the sender ID is supplied by the client and is not compared with the mailbox ID in the validated session. A client can claim another sender ID. The server should derive sender identity from the session instead of trusting this field.

### Body stream

After `SEND_EMAIL_BODY`, the client prompts for lines of text. A line containing only `.` ends input. The lines are joined with `\n` and encoded as UTF-8. The client sends body frame(s), followed by an authenticated transport stream terminator.

The server reads body frames until `read_frame()` returns `None`, stores each frame in `email_frames`, and then calls `finalize_email()` to set `completed = 1`.

The server does not send a separate application-level success response after finalization. The client prints `sent!` after writing the terminator, not after receiving a server confirmation.

### Known send-path issues

1. **Recipient-not-found state mismatch:** if the recipient does not exist, the server sends `NON_EXISTENT_PEER` and returns to its outer request loop. The client prints an error but still prompts for and sends the body frames. Those frames are then interpreted by the server as new application requests, so the connection can become desynchronized.
2. **Incorrect chunk-loop bound:** the client iterates using `len(lines)` rather than `len(body)`. The slice uses byte offsets into `body`, but the loop range is based on the count of input lines. Large bodies are therefore not reliably split into transport-sized frames.
3. **No explicit frame-size enforcement:** `TransportClient.write_frame()` does not enforce `MAX_DATA_BYTES_PER_FRAME`. An oversized body payload can fail when the transport tries to encode the header.
4. **No upload acknowledgement:** after the client sends the terminator, it does not wait for an application response confirming that the server finalized the message.

## 7. Mailbox-header listing (`FETCH_HEADERS`)

### Request

```text
FETCH_HEADERS (1 byte) || SESSION_ID (32 bytes)
```

The server validates the session and returns `SESSION_VALIDATED`, then calls:

```python
list_emails(mailbox_id, completed_only=True)
```

The database default page size is 50. The application does not expose pagination parameters, so one `list` command returns at most 50 completed messages. The database query orders by sequence descending (newest first).

### Metadata record format

Each metadata record is serialized as a variable-length byte sequence:

```text
SEQUENCE (8 bytes, big-endian)
|| SENDER_LENGTH (1 byte)
|| SENDER_ID (variable)
|| SUBJECT_LENGTH (2 bytes, big-endian)
|| SUBJECT (variable)
|| SENT_AT (32 ASCII bytes)
```

`sent_at` is generated by the database as a UTC ISO-8601 timestamp with microsecond precision. `serialize_metadata()` requires its ASCII representation to be exactly 32 bytes.

The server concatenates serialized records into a byte buffer, emits transport frames no larger than `MAX_DATA_BYTES_PER_FRAME`, and ends the response with `end_stream()`. A mailbox with no completed messages produces an empty stream followed by the terminator.

The client parser is incremental: it keeps partial sequence, sender, subject, and timestamp fields between transport frames. This allows a metadata record to cross frame boundaries and allows multiple records to share one frame.

## 8. Message-body retrieval (`READ_EMAIL`)

### Request

```text
READ_EMAIL (1 byte) || SESSION_ID (32 bytes) || SEQUENCE_TEXT (ASCII bytes)
```

The client constructs the request from the text after the `read` command. The server parses it using `int(frame[33:])`.

### Successful response path

For a valid sequence, the server sends:

1. `SESSION_VALIDATED`.
2. `STREAMING_EMAIL_BODY`.
3. A display header frame containing `from: ...\nsubject: ...\n`.
4. Each stored body frame in database frame-index order.
5. An authenticated stream terminator.

The client reads the display header and body frames until the terminator and prints each frame after decoding it as text.

### Invalid-sequence response issue

The current server sends `STREAMING_EMAIL_BODY` **before** it calls `get_email()`. If parsing or lookup fails, it then sends `INVALID_SEQUENCE_NUMBER` and continues the outer request loop without sending a stream terminator. The client expects `INVALID_SEQUENCE_NUMBER` immediately after `SESSION_VALIDATED`; instead it first receives `STREAMING_EMAIL_BODY`, treats that as the start of the stream, and waits for a terminator. The server is waiting for the next request, so this path can block the client and desynchronize the connection.

The lookup should occur before announcing the stream, and every stream response path should end consistently.

## 9. Client commands

| Command | Current behavior |
|---|---|
| `register` | Prompts for email ID, password, and confirmation; attempts account creation. |
| `login` | Prompts for email ID and password; attempts authentication. |
| `send` | Requires a local session, then sends recipient, subject, and a dot-terminated text body. |
| `list` | Requires a local session, retrieves up to 50 completed headers, and prints sequence, sender, subject, and timestamp. |
| `read [n]` | Requires a local session and requests the message body with sequence `n`. |
| `quit` | Clears local session fields and closes the transport writer. |

The CLI stores the session ID and the email ID returned by the successful login/registration path. It does not currently provide message pagination, attachments, rich text, search, deletion, or a GUI.

## 10. Error handling and remaining application work

- The `split_data()` parser raises `ValueError` for malformed length-prefixed fields. The request handler does not map all parsing failures into a defined response.
- Database exceptions other than the explicitly handled `AuthenticationError`, `DuplicateClientError`, and `ClientNotFoundError` can propagate out of the application handler.
- The CLI's send flow does not validate every expected status response before proceeding.
- The server does not enforce sender identity from the authenticated session.
- The application has no rate limiting, account lockout, or general duplicate-request/idempotency mechanism.
- Argon2id and SQLite calls are synchronous and are invoked directly from async request handlers.
- `mark_email_sent()` is available in the database API but is not called by the current application. There is no implemented external delivery or sender-side sent-mail workflow.

The implementation status and security implications are summarized in [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) and [THREAT_MODEL.md](THREAT_MODEL.md).
