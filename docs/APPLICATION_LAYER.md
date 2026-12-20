# Application Layer

This document describes the application protocol carried inside the encrypted transport. The current client exposes registration, login, message submission, mailbox-header listing, and message-body retrieval.

> The protocol is experimental. The remaining error-handling and upload issues listed in sections 6, 8 and 10 mean that the CLI flows should not be treated as production-ready.

## 1. Division of responsibility

| Concern                                                              | Owner                                 |
| -------------------------------------------------------------------- | ------------------------------------- |
| Identity bootstrap, handshake, encryption, record framing            | `TransportServer` / `TransportClient` |
| Request opcodes, parsing, sessions, application dispatch             | `EmailServer` / `EmailClient`         |
| Password hashing, accounts, mailboxes, message metadata, body frames | `EmailDatabase`                       |

After the transport handshake, the server calls `EmailServer.handle_client(client_identity_token)`. The application passes that token to transport read/write methods to select the connection. The device identity token is not used as the application account identity; application requests use a separate session ID.

## 2. Opcodes

### Client requests

Defined in `src/shared/application_requests.py`:

| Name            |  Value | Purpose                                     |
| --------------- | -----: | ------------------------------------------- |
| `LOGIN`         | `0x01` | Authenticate an account                     |
| `REGISTER`      | `0x02` | Create an account and mailbox               |
| `SEND_EMAIL`    | `0x03` | Begin submitting a message                  |
| `FETCH_HEADERS` | `0x04` | List completed message metadata             |
| `READ_EMAIL`    | `0x05` | Retrieve a message body by mailbox sequence |

### Server responses

Defined in `src/shared/application_responses.py`:

| Name                      |  Value | Payload after response byte | Purpose                                                                       |
| ------------------------- | -----: | --------------------------- | ----------------------------------------------------------------------------- |
| `AUTH_SUCCESS`            | `0x01` | 32-byte session ID          | Login succeeded                                                               |
| `INVALID_CREDS`           | `0x02` | none                        | Login failed                                                                  |
| `REGISTRATION_SUCCESS`    | `0x03` | 32-byte session ID          | Registration succeeded                                                        |
| `EMAIL_TAKEN`             | `0x04` | none                        | Account ID already exists                                                     |
| `SESSION_VALIDATED`       | `0x05` | none                        | Session accepted for the requested operation                                  |
| `SESSION_EXPIRED`         | `0x06` | none                        | Session missing or expired                                                    |
| `SEND_EMAIL_BODY`         | `0x07` | none                        | Server is ready to receive message-body frames                                |
| `NON_EXISTENT_PEER`       | `0x08` | none                        | Recipient account/mailbox was not found                                       |
| `STREAMING_EMAIL_BODY`    | `0x09` | none                        | Read operation is entering its stream response                                |
| `INVALID_SEQUENCE_NUMBER` | `0x0A` | none                        | Requested mailbox sequence was out of range, not found or could not be parsed |
| `FROM_ID_VALIDATED`       | `0x0B` | none                        | Sender ID in the metadata frame matches the session's mailbox                 |
| `INVALID_FROM_ID`         | `0x0C` | none                        | Sender ID does not match the session's mailbox                                |

Request and response opcodes are separate namespaces, so the same numeric value can have a different meaning depending on direction.

## 3. Common encoding conventions

- Integer lengths and sequence numbers are unsigned, big-endian values unless noted otherwise.
- `email_id`, password, sender ID, and subject are byte strings. The CLI encodes user-entered values with UTF-8/default `.encode()`.
- The initial request opcode is one byte.
- Each `write_frame()` call carries one application payload inside one encrypted transport record. A transport stream terminator is sent only when the application explicitly calls `end_stream()`.

`EmailServer.split_data(frame, split_count)` reads `split_count` one-byte-length-prefixed fields and returns those fields followed by the remaining bytes. It raises `IndexError` when a length byte is missing (for example an empty frame). The server handles that error for `LOGIN` and `REGISTER` but not for the `SEND_EMAIL` metadata frame. It does not detect a field that is shorter than its declared length: the slice is silently truncated.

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

The client limits both fields to 255 bytes because each length prefix is one byte. The database API enforces the same 1 to 255 byte limits. The client does not reject empty fields. The server answers an empty `LOGIN` frame or empty credentials with `INVALID_CREDS`, and an empty `REGISTER` frame or an empty email ID or password with `EMAIL_TAKEN`; the connection stays open.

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

`Session.expiry` is initialized to `time.monotonic() + 86400` (24 hours). `validate_session_expiry()` is called for `SEND_EMAIL`, `FETCH_HEADERS`, and `READ_EMAIL`. It removes an expired entry from the dictionary and rejects it. It looks the ID up with `self.active_sessions.get(session_id)`, so an ID the server has never issued is rejected the same way as an expired one and the server replies `SESSION_EXPIRED`.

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

The CLI checks the recipient ID length against 255 bytes and the subject length against 65,535 bytes, the same limits the database enforces. It does not reject an empty recipient.

The server then runs three checks in order:

1. It derives the mailbox ID from the sender ID and compares it with the mailbox ID of the validated session. On a mismatch it sends `INVALID_FROM_ID` and returns to its request loop. On a match it sends `FROM_ID_VALIDATED`.
2. It resolves the recipient mailbox and creates an incomplete email row in that mailbox. If the recipient does not exist, or the recipient ID is empty, it sends `NON_EXISTENT_PEER` and returns to its request loop.
3. Otherwise it sends `SEND_EMAIL_BODY`. The sender ID and subject are stored as metadata.

The client reads the reply to its metadata frame twice: first for `INVALID_FROM_ID` (or `FROM_ID_VALIDATED`), then for `NON_EXISTENT_PEER` (or `SEND_EMAIL_BODY`). It stops the send if either error is returned and does not transmit a body.

### Body stream

After `SEND_EMAIL_BODY`, the client prompts for lines of text. A line containing only `.` ends input. The lines are joined with `\n` and encoded as UTF-8. The client sends body frame(s), followed by an authenticated transport stream terminator.

The server reads body frames until `read_frame()` returns `None`, stores each frame in `email_frames`, and then calls `finalize_email()` to set `completed = 1`.

The server does not send a separate application-level success response after finalization. The client prints `sent!` after writing the terminator, not after receiving a server confirmation.

The client splits the encoded body into slices of at most `MAX_DATA_BYTES_PER_FRAME` bytes, one `write_frame()` call per slice.

### Known send-path issues

1. **No upload acknowledgement:** after the client sends the terminator, it does not wait for an application response confirming that the server finalized the message.
2. **Interrupted uploads:** the sequence number is allocated when the email row is created, before the body arrives. If the client disconnects mid-upload, the connection error is not handled by the cleanup block, which only handles `EmailNotFoundError` and `EmailStateError`. The incomplete row stays in the database, its sequence number is never used by a completed email, and the row is hidden from `list` and `read`.
3. **Unhandled errors:** a `SEND_EMAIL` metadata frame that is empty or too short makes `split_data()` raise `IndexError`, and an empty sender ID makes `mailbox_id_for()` raise `ValidationError`. Neither is inside a `try` block, so the connection closes. The shipped client never sends either. Database errors (`EmailDBError`) are not caught either.
4. **No explicit frame-size enforcement:** `TransportClient.write_frame()` does not enforce `MAX_DATA_BYTES_PER_FRAME`; the client's own chunking keeps body frames within the limit.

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

The client constructs the request from the text after the `read` command. The server parses it using `int(frame[33:])`, looks up the email with `get_email()`, and treats an email that is not finalized as not found.

### Successful response path

For a valid sequence, the server sends:

1. `SESSION_VALIDATED`.
2. `STREAMING_EMAIL_BODY`.
3. A display header frame containing `from: ...\nsubject: ...\n`.
4. Each stored body frame in database frame-index order.
5. An authenticated stream terminator.

The client reads the display header and body frames until the terminator and prints each frame with `print(frame.decode())`. Each frame is decoded on its own, so a multi-byte UTF-8 character split across two frames raises `UnicodeDecodeError`, and `print()` adds a newline after every frame. The client also prints sender, subject and body text without removing terminal control characters.

### Invalid-sequence response

The server parses the sequence and calls `get_email()` before announcing a stream. If the text is not an integer, the number is out of range (zero, negative or too large), no such email exists, or the email has not been finalized, the server sends `SESSION_VALIDATED` followed by `INVALID_SEQUENCE_NUMBER` and returns to its request loop. There is no stream to terminate. The client prints `sequence number is invalid.` and the connection remains usable.

### Unfinished emails

`get_email()` returns an email whose body has not been finalized, so the server checks `completed` itself. An unfinished email (an upload in progress or one that was interrupted) is treated like a missing one: the server replies `INVALID_SEQUENCE_NUMBER` before it sends any stream status. Unfinished emails are also left out of `list`.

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

- Most invalid input returns an error response and leaves the connection open: empty `LOGIN` or `REGISTER` frames, empty credentials, an empty recipient, an unknown session ID, and an invalid or unfinished email sequence. Still unhandled: an empty or too-short `SEND_EMAIL` metadata frame (`IndexError`) and an empty sender ID (`ValidationError`), which close the connection.
- Database exceptions other than the explicitly handled `AuthenticationError`, `DuplicateClientError`, `ClientNotFoundError`, `ValidationError` (register and send paths), `EmailNotFoundError` and `EmailStateError` can propagate out of the application handler. `EmailDBError` is not caught anywhere.
- `list` returns at most the newest 50 completed messages; there is no pagination, so older messages cannot be listed.
- The application has no rate limiting, account lockout, or general duplicate-request/idempotency mechanism.
- Argon2id derivation runs in a worker thread and database calls are awaited through `aiosqlite`; neither blocks the event loop directly.
- Application sessions are not removed when the transport connection closes.
- `mark_email_sent()` is available in the database API but is not called by the current application. There is no implemented external delivery or sender-side sent-mail workflow.

The implementation status and security implications are summarized in [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) and [THREAT_MODEL.md](THREAT_MODEL.md).
