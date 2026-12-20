# Encrypted Record Layer

## 1. Overview

After the handshake, each endpoint holds separate directional AES-256-GCM keys, HMAC-SHA3-256 keys, and 64-byte record counters. The record layer transports one plaintext payload per `write_frame()` call. It does not fragment oversized payloads and does not automatically append a stream terminator after every frame.

The application decides whether a sequence of frames forms a stream and calls `end_stream()` when that stream is complete. Simple request/response exchanges can consist of individual frames without a terminator.

## 2. Data-frame wire format

A data record is written in this order:

```text
HEADER (3 bytes)
HMAC (32 bytes)
NONCE (12 bytes)
CIPHERTEXT (variable)
GCM_TAG (16 bytes)
```

Equivalent concatenation:

```text
HEADER || HMAC || NONCE || CIPHERTEXT || GCM_TAG
```

`HEADER` is an unsigned, big-endian 24-bit integer. It contains the length of the AES-GCM ciphertext **including the 16-byte GCM tag**, but **excluding the 12-byte nonce**. The receiver therefore reads `12 + int.from_bytes(HEADER, "big")` bytes for the encrypted body.

## 3. Header authentication and record counter

For every data record, the sender:

1. Increments its 64-byte directional counter, interpreted as a big-endian integer.
2. Encrypts the plaintext with AES-256-GCM, passing the incremented counter bytes as associated authenticated data (AAD).
3. Creates a three-byte header containing `len(encrypted_frame) - 12`.
4. Computes HMAC-SHA3-256 over:

   ```text
   HEADER || COUNTER
   ```

5. Writes the header, HMAC, and encrypted frame.

The receiver:

1. Reads the three-byte header and 32-byte HMAC.
2. Increments its expected directional counter.
3. Verifies HMAC-SHA3-256 over `HEADER || COUNTER`.
4. If the header is not the zero-valued stream terminator, reads the 12-byte nonce and the declared encrypted body length.
5. Decrypts and authenticates the body using AES-GCM with the same counter as AAD.
6. Returns the plaintext payload.

The HMAC authenticates the declared length and record counter before the receiver reads the body. It does **not** cover the ciphertext bytes; AES-GCM authenticates the nonce, ciphertext, tag, and counter AAD.

## 4. AES-GCM nonce

`shared/crypto.py` creates a fresh 12-byte nonce using `os.urandom(12)` for each encrypted frame. The nonce is transmitted in cleartext before the ciphertext and tag.

The current implementation does not maintain a per-key nonce registry or derive nonces deterministically from the record counter. AES-GCM requires nonce uniqueness for each key, so the random-nonce collision risk and maximum data volume per traffic key still need an explicit policy.

## 5. Frame size and fragmentation

The header can encode values from `0` through `0xFFFFFF`. The source defines:

```python
MAX_DATA_BYTES_PER_FRAME = 0xFFFFFF - 16
```

This is 16,777,199 bytes of plaintext per frame. The 16-byte GCM tag is included in the header length; the 12-byte nonce is excluded.

`write_frame()` does not check this configured maximum and does not split a large payload. It encodes the ciphertext-plus-tag length into three bytes. A payload that exceeds the representable range will fail when the header is converted to three bytes. Fragmentation, reassembly, and a transport-level maximum check are not implemented in the shared record API.

The application does its own splitting. The server packs the mailbox-header stream into frames of at most `MAX_DATA_BYTES_PER_FRAME`, and the client's send path splits the encoded body into slices of that size using `range(0, len(body), MAX_DATA_BYTES_PER_FRAME)`. Nothing enforces the limit for other callers, and a payload over the limit raises `OverflowError` after the sending counter has already advanced, which leaves the session unusable; see [APPLICATION_LAYER.md](APPLICATION_LAYER.md).

## 6. Authenticated stream terminator

The stream terminator is a zero-length header followed by its HMAC:

```text
00 00 00 || HMAC-SHA3-256(00 00 00 || COUNTER)
```

It contains no nonce, ciphertext, or GCM tag.

The sender increments the sending counter, computes the HMAC over the three zero bytes and the updated counter, then writes the header and HMAC. The receiver increments its expected counter and verifies that HMAC before returning `None` from `read_frame()`.

`write_frame()` does not call `end_stream()` automatically. Current application usage is:

| Direction | Application exchange | Terminator behavior |
|---|---|---|
| Client → server | Login/registration request | One request frame; no explicit terminator |
| Client → server | Send request and message metadata | Request frame and metadata frame; no terminator between them |
| Client → server | Uploaded message body | One or more body frames, then client calls `end_stream()` |
| Server → client | Login/registration or one status response | One response frame; no terminator |
| Server → client | Mailbox-header listing | Zero or more payload frames, then server calls `end_stream()` |
| Server → client | Message-body retrieval | Status/metadata/body frames, then server calls `end_stream()` on the successful path |

The server's top-level application loop skips a `None` returned when it is waiting for the next request. While receiving an email body, it instead treats `None` as the end of the body stream.

## 7. Counter state and record ordering

Counters are independent for client-to-server and server-to-client traffic. HKDF derives each initial 64-byte value from the corresponding directional AES key and the direction-specific salt ordering described in [CRYPTOGRAPHIC_HANDSHAKE.md](CRYPTOGRAPHIC_HANDSHAKE.md).

Each sender and receiver increments its counter before processing a record. The counter is included in the HMAC input and is also supplied as AES-GCM AAD. The receiver therefore expects the next counter value in that direction. Reordered, repeated, or skipped record state does not match the receiver's expected HMAC input.

The counters are stored in `TransportSession` (`src/shared/transport.py`) so state persists across calls on a connection. The current source does not define a counter-exhaustion or wraparound policy. A production protocol would need explicit limits and a rekey or connection-termination strategy.

## 8. TCP and record-layer responsibilities

TCP provides an ordered byte stream. The record layer delimits each encrypted frame using the authenticated 24-bit header and checks directional record ordering using its counter state.

The record counter is not an application-level idempotency mechanism. A client can intentionally submit the same application operation again in a new valid session; the application layer has no general duplicate-request identifier or replay policy for such operations.
