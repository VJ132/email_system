# Cryptographic Wire Protocol Tests

These tests exercise the real `TransportClient` and `TransportServer` classes from `src/`: the hybrid handshake (ML-KEM-768, X25519, ML-DSA-65) and the encrypted record layer (AES-256-GCM, HMAC-SHA3-512, per-direction counters). They run the actual handshake over TCP on loopback and check the bytes on the wire, so what they report is how the committed code behaves, not how the documentation says it should.

The tests do not prove the protocol secure. They show that specific attacks and mistakes (listed below) are rejected, and they document the gaps that exist today.

**Tested against:** commit `4809b59` (`fix: handle invalid requests and unfinished emails, add wire protocol tests`), Python 3.12.3, `cryptography` 50.0.2, `aiosqlite` 0.22.1, Linux.

## Running

From the repository root:

```bash
python tests/main.py
```

Requirements are the same as the project's (`cryptography`, `aiosqlite`, Python 3.12+). The full run takes about 17 seconds. The exit code is 1 if any test fails, otherwise 0.

Nothing outside a temporary directory is touched. Each test gets its own server keys, client keys and listening socket, and deletes them afterwards. The real `keys/` and database directories are not used. The tests point the transports at the temporary directories by replacing the module-level `keys_dir` in `server.transport.main` and `client.transport.main`.

The tests listen on `::1`, so the machine needs an IPv6 loopback address.
## Files

| File              | Purpose                                                                                                                       |
| ----------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| `main.py`         | Runs every test, prints one line each and a summary.                                                                          |
| `handshake.py`    | Handshake tests (24).                                                                                                         |
| `record_layer.py` | Record layer tests (23).                                                                                                      |
| `helpers.py`      | Test harness, a recording and bit-flipping TCP proxy, an in-memory client/server session pair, and the wire layout constants. |

### How the tests work

- **Harness.** Starts a real `TransportServer` on a free port with an echo handler, and connects real `TransportClient` objects by calling `establish_symmetric_keys()` directly.
- **Proxy.** Sits between client and server, records every byte in both directions, and can flip one bit at any absolute stream offset. This is how handshake tampering and replay are tested. The byte ranges of each handshake message are in `helpers.py` (`S2C_RECONNECT`, `C2S_RECONNECT`).
- **In-memory pair.** Two sessions with random keys connected through in-memory buffers. Record layer attacks (flip, truncate, replay, reorder, drop, reflect) need exact control over every byte, so they do not use sockets.

### Result labels

| Label             | Meaning                                                                                                               |
| ----------------- | --------------------------------------------------------------------------------------------------------------------- |
| `PASS`            | Behaved as expected.                                                                                                  |
| `FAIL`            | Behaved incorrectly. This is a bug, or a protocol property that does not hold.                                        |
| `KNOWN`           | A documented limitation. The test asserts the desired behavior and is expected to fail until the limitation is fixed. |
| `UNEXPECTED PASS` | A `KNOWN` test passed, so the limitation was probably fixed and the test (and docs) should be updated.                |

## What each test checks

### Handshake (`handshake.py`)

| Test | What it does |
| --- | --- |
| first-connection wire sizes | A first connection sends exactly 14,295 bytes server to client and 10,892 bytes client to server. |
| reconnect wire sizes | A reconnect with the server pin and token sends exactly 8,970 and 9,004 bytes. |
| both sides derive identical session keys | Client sending key equals server receiving key, and the reverse, for the AES keys, HMAC keys and counters. |
| sending and receiving keys are distinct | The four AES/HMAC keys are all different, and the two counters differ. |
| encrypted echo works after the handshake | Sends several frames and a stream terminator through the new session and gets them back unchanged. |
| identity token is SHA3-512 of the public key | The token equals `SHA3-512(client ML-DSA public key)`, and the server stored that same key. |
| the same key is given the same token again | A client that forgets its token and registers again gets the same token. |
| server key is pinned on first use | First connection stores the server's real ML-DSA key and sends flag `0x01`. Second connection sends `0x00` and the server does not resend its key. |
| a wrong server pin is rejected | A client pinned to a different server key refuses the server and stores no token. |
| handshake_ctx is unique per connection | The 32-byte value differs between two connections. |
| server keys are fresh per handshake | The server's ML-KEM public key, X25519 public key and salt differ between two connections. |
| reconnect derives new keys | None of the six derived values repeat on the next connection. |
| signatures are domain separated | A real server signature verifies with the right label, and fails under another label, another `handshake_ctx`, no `handshake_ctx`, and an empty context. |
| server-to-client tampering is rejected | Flips one bit in each of the 7 server messages (and parts) in turn. The client must refuse and the server must not create a session. |
| client-to-server tampering is rejected | Flips one bit in each of the 9 client fields in turn. The server must not create a session and the client must not end up with a working channel. |
| replayed client handshake is rejected | Replays a recorded client handshake while the original client is still connected. The server closes the replay, the original session is not replaced and still works. |
| replayed client handshake creates no session | Replays it after the original client left. No session is created. |
| unknown identity token is dropped | A client presenting a random token is disconnected. |
| another key cannot use someone's token | A client with a different key presents another client's token. It is dropped and the real client's session is untouched. |
| stalled connection does not block others | A connection that never sends anything does not stop another client from connecting and exchanging data. |
| garbage input does not crash the handler | Random and constant byte streams, a short registration, and an immediate disconnect create no session and raise no unhandled exceptions. |
| client detects a replayed server transcript (known limitation) | A fake server replays a recorded server handshake. The desired behavior is that the client refuses. |
| server closes a stalled handshake (known limitation) | A connection that stops sending mid-handshake should be closed by the server within 2 seconds. |
| registration is stored only after proof of key (known limitation) | A client that offers a public key and never signs anything should not leave a record on disk. |

### Record layer (`record_layer.py`)

| Test | What it does |
| --- | --- |
| frame layout and header value | A frame is `header(3) + HMAC(32) + nonce(12) + ciphertext + tag(16)`, and the header equals payload length plus 16. |
| round trip across sizes, both directions | 0 to 1 MiB + 1 bytes in both directions, covering the 1 MiB threshold where the server switches to a worker thread. |
| an empty frame is not a terminator | An empty payload reads back as `b""`, not as the end-of-stream marker. |
| stream terminator | A terminator reads as `None`, and frames after it still work. |
| counters advance by one per frame | Both sides advance by exactly one per frame, and a terminator also consumes one. |
| header tampering is rejected | Flips a bit in each of the 3 header bytes. |
| HMAC tampering is rejected | Flips a bit at the start, middle and end of the HMAC. |
| nonce, ciphertext and tag tampering is rejected | Flips a bit in each; AES-GCM rejects it. |
| truncated frames are rejected | Cuts a frame after 0, 2, 3, 20, 34, 35, 46, 60 and 100 bytes. |
| replayed frame is rejected | Delivering the same frame twice fails the second time. |
| reordered frames are rejected | Delivering frame 2 before frame 1 fails. |
| a dropped frame is detected | Delivering only frame 2 fails. |
| a dropped terminator is detected | Removing the terminator so two streams run together fails. |
| reflected frames are rejected | A client frame sent back to the client, and a server frame sent back to the server, fail. |
| forged terminator is rejected | A terminator with a random HMAC fails. |
| replayed terminator is rejected | An old terminator delivered later fails. |
| bad HMAC is rejected before the body is read | A header claiming a 16 MB body with a random HMAC fails within 2 seconds instead of waiting for the body. |
| ciphertext is bound to its counter | Decrypting with the next counter as AAD fails. |
| nonces do not repeat | 20,000 encryptions produce 20,000 different nonces. |
| echo over a real handshake, sizes around 1 MiB | 1 byte, 1 MiB - 1, 1 MiB, 1 MiB + 1 and 4 MiB frames over a real session. |
| largest frame over a real handshake | A 16,777,199 byte frame (the largest the 24-bit header allows) is echoed intact, and the session stays usable. |
| 300 small frames over a real handshake | 300 frames of varying size in sequence. |
| oversized write leaves the session usable | A payload one byte over the maximum is rejected without breaking the session. |

## Results

Final run, `python tests/main.py`:

```text
RESULTS: 43 passed, 1 failed, 3 known limitations, 0 unexpected passes
```

Total run time: 17 seconds.

### Failing test: oversized write corrupts the sender's counter

```text
FAIL: record layer: oversized write leaves the session usable
    after the oversized write failed, the next normal frame was rejected: the sender's counter had already advanced for a frame that was never sent
```

`write_frame()` increments the sending counter first, then encrypts, then converts the length to a 3-byte header. A payload of 16,777,200 bytes or more raises `OverflowError` at the header conversion, after the counter has already moved. Nothing is sent, but the sender is now one counter value ahead of the receiver, so every later frame fails its HMAC check and the session is permanently broken.

The current application never sends a frame that large, because it splits data into frames of at most `MAX_DATA_BYTES_PER_FRAME`, so this is not reachable in normal use. It matters for any caller that does not split, because the failure is silent and unrecoverable.

Suggested fix in `write_frame()` (client and server): check `len(data) <= MAX_DATA_BYTES_PER_FRAME` before touching the counter, and raise `ValueError` if it is not.

### Known limitations

| Test | Observed | Why it matters |
| --- | --- | --- |
| client detects a replayed server transcript | The client's handshake completed without an error (`ok`) against a fake server that only replayed recorded server bytes. | The handshake has no key-confirmation step, so a client cannot tell that the server never derived the same keys. The connection is unusable (an attacker cannot produce a valid HMAC), so the impact is that the client learns of the failure only on its first read. This matches the "no transcript-bound confirmation" limitation in `THREAT_MODEL.md`. |
| server closes a stalled handshake | After sending its 32-byte `handshake_ctx`, the server kept the connection open for the whole 2 seconds with no data from the client. | There is no handshake deadline. Idle connections stay open until the peer closes them. |
| registration is stored only after proof of key | The server created the client's key directory immediately after receiving a public key, before any signature from the client. | Anyone can create client records on the server's disk without completing a handshake. |

### Tampering results by field

One bit was flipped at the middle byte of each field in a reconnect handshake. In every case the server ended up with no active session.

Server to client:

| Field | Client result |
| --- | --- |
| `handshake_ctx` | Dropped (the server rejected the client's signature, which was made over the altered value) |
| server ML-KEM public key | Client rejected |
| server ML-KEM signature | Client rejected |
| ML-KEM ciphertext | Client rejected |
| server X25519 public key | Client rejected |
| server salt | Client rejected |
| server handshake signature | Client rejected |

Client to server:

| Field | Client result | Channel usable |
| --- | --- | --- |
| server key pin flag | Client rejected | n/a |
| identity token flag | Timed out (the server and client each wait for data the other will never send) | n/a |
| identity token | Dropped | n/a |
| client ML-KEM public key | Dropped | n/a |
| client ML-KEM signature | Dropped | n/a |
| ML-KEM ciphertext | **Reported success** | No |
| client X25519 public key | **Reported success** | No |
| client salt | **Reported success** | No |
| client handshake signature | **Reported success** | No |

In the last four rows the server correctly rejects the handshake, but the client has already sent its final message and does not wait for a reply, so it returns as if it had succeeded. The channel never works, and the client finds out on its first read. This is the same missing key confirmation described above.

## Do the tests catch real breakage?

Each of these changes was made to a scratch copy of the code, one at a time, and the suite was run. Every change was caught by the tests that should catch it. The oversized-write test already fails on unmodified code, so it is left out of the lists.

| Deliberate change | Tests that failed |
| --- | --- |
| Server never checks record HMACs | header, HMAC, replayed frame, reordered, dropped frame, dropped terminator, reflected, forged terminator, replayed terminator, bad HMAC before body |
| Record HMAC no longer covers the counter | replayed frame, reordered, dropped frame, dropped terminator, replayed terminator |
| AES-GCM nonce is always zero | nonces do not repeat |
| `handshake_ctx` is a constant | handshake_ctx unique, both replay tests |
| Client skips the server's handshake-values signature | server-to-client tampering |
| Server skips the client's ML-KEM key signature | client-to-server tampering, other key cannot use someone's token, garbage input |
| Server reuses its ML-KEM and X25519 keys | server keys fresh per handshake (plus three tests that share state across the run) |
| Identity token includes random bytes again | token is SHA3-512 of the key, same key same token |

When the HMAC stops covering the counter, replays are still rejected, but by AES-GCM (which also binds the counter) instead of the HMAC. The tests expect the HMAC to reject them, so they report the change.

## Not covered

- **Concurrent handshakes.** The tests swap a module-level key directory per client, so two clients cannot handshake at the same time inside one test process.
- **Counter exhaustion.** The 512-bit counter cannot realistically wrap, and rollover behavior is untested.
- **Application layer.** Requests, sessions, mailboxes and the database are not exercised here.
- **Timing and side channels.** HMAC comparison uses the library; constant-time behavior is not measured.
- **Key file permissions and rotation.**
- **Formal properties.** Nothing here substitutes for a review of the protocol design (key confirmation, transcript binding, forward secrecy).
