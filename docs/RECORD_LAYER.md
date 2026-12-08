# Encrypted Record Layer

## 1. Overview

After the handshake, each endpoint has separate directional AES-256-GCM keys, HMAC-SHA3-256 keys, and 64-byte counter state. Each application message is currently carried in exactly one data frame. The client follows each data frame with an authenticated stream terminator; the server does not send one.

## 2. Data-frame wire format

The exact wire order is:

```text
+----------------------+-----------------------------+
| Field                | Size                        |
+----------------------+-----------------------------+
| HEADER               | 3 bytes                     |
| HMAC                 | 32 bytes                    |
| NONCE                | 12 bytes                    |
| CIPHERTEXT           | Variable                    |
| GCM TAG              | 16 bytes                    |
+----------------------+-----------------------------+
```

Equivalent concatenation:

```text
HEADER || HMAC || NONCE || CIPHERTEXT || GCM_TAG
```

The 3-byte header is an unsigned big-endian integer. It contains the length of the AES-GCM ciphertext **including** its 16-byte tag, but **excluding** the 12-byte nonce. The encrypted frame body read by the receiver is therefore `12 + header_length` bytes.

## 3. Header authentication and sequence counter

For every data frame, the sender:

1. Increments its 64-byte directional counter by one, interpreted as a big-endian integer.
2. Encrypts the plaintext using AES-256-GCM, with the incremented counter bytes as associated authenticated data (AAD).
3. Sets the header to `len(encrypted_frame) - 12`, where `encrypted_frame` includes the nonce, ciphertext, and tag.
4. Computes HMAC-SHA3-256 over:

```text
HEADER || COUNTER
```

5. Writes the header, 32-byte HMAC, and encrypted frame.

The receiver:

1. Reads the 3-byte header and 32-byte HMAC.
2. Increments its expected directional counter.
3. Verifies the HMAC over `HEADER || COUNTER`.
4. If the header is nonzero, reads the 12-byte nonce plus the declared encrypted-frame length.
5. Decrypts and authenticates using AES-256-GCM with the same counter as AAD.
6. Returns the plaintext of that frame to the caller (`read_frame()` returns `None` for a terminator).

HMAC authenticates the header and sequence number before the body is read. It does **not** cover the ciphertext bytes. AES-GCM separately authenticates the nonce/ciphertext/tag and the counter supplied as AAD.

## 4. AES-GCM nonce

The helper `encrypt_payload()` in `shared/crypto.py` creates a 12-byte nonce with `os.urandom(12)` for each frame. The nonce is transmitted in cleartext before the ciphertext and tag.

AES-GCM requires nonce uniqueness under a given key. The current implementation uses random nonces and does not maintain an explicit per-key nonce registry or deterministic nonce allocator. The nonce lifecycle and collision-risk policy therefore remain important design considerations, especially if the number of frames per traffic key grows.

## 5. Frame and message size

The header is 24 bits, so the maximum value it can encode is `0xFFFFFF`.

The current implementation defines:

```python
MAX_DATA_BYTES_PER_FRAME = 0xFFFFFF - 16
```

The 16-byte GCM tag is included in the header length. The 12-byte nonce is excluded. Thus the configured maximum plaintext per frame is `0xFFFFFF - 16` bytes.

The current `write_frame()` sends one frame per call. It does **not** fragment larger data and does not check `MAX_DATA_BYTES_PER_FRAME`; a plaintext above the limit fails when the length is encoded into the 3-byte header. Earlier revisions fragmented and reassembled larger messages; that behavior was removed when the transport was separated from the application layer. Current application messages (login/registration) are well under 1 KiB.

## 6. Authenticated stream terminator

The terminator is:

```text
00 00 00 || HMAC-SHA3-256(STREAM_END || COUNTER)
```

where:

```python
STREAM_END = b"\x00" * 3
```

The sender increments the directional counter for the terminator, computes the HMAC over the zero-length header and that counter, then writes the 3-byte header and 32-byte HMAC. There is no nonce, ciphertext, or GCM tag for a terminator.

The receiver increments its expected counter and verifies the HMAC before treating the zero header as a terminator. The terminator consumes a counter value just like a data frame.

In the current code the **client** appends a terminator after every frame it writes, and the **server** does not. The server's `read_frame()` therefore returns `None` once after each client frame, which the application loop skips. Client `read_frame()` expects exactly one frame per server response and no terminator.

## 7. Counter state and record ordering

Counters are independent for client-to-server and server-to-client traffic. The initial 64-byte values are derived by HKDF from the corresponding directional AES key and direction-specific salt ordering.

Each sender and receiver increments its own counter before processing a record. Since the counter is included in the HMAC input and is also used as GCM AAD, the receiver expects the next record in that direction. Old, duplicated, or skipped sequence values do not authenticate against the receiver's expected counter.

Counter state is stored in the per-connection `TransportSession` object (`shared/transport.py`) on both client and server, so it persists across any number of reads and writes on one connection. This replaces the earlier arrangement in which the client `write()` did not return its advanced counter. Counter exhaustion/overflow still needs an explicit policy before long-lived or production use.

## 8. Current receive behavior

`read_frame()` on both sides reads the 3-byte header and 32-byte HMAC, increments the expected counter, verifies the HMAC, and then (for a nonzero header) reads and decrypts one frame body. Callers loop on it; the server application loop treats `None` as "skip". Frame counts and message assembly are no longer reported by the transport. Application-level dispatch is described in [APPLICATION_LAYER.md](APPLICATION_LAYER.md).

## 9. TCP and record-layer responsibilities

TCP provides an ordered byte stream and handles network packet retransmission. The record layer independently authenticates record metadata and checks the expected directional sequence state. The counter mechanism is not an application-level duplicate-request control: an application message deliberately submitted again inside a new valid session is a separate application-layer event.
