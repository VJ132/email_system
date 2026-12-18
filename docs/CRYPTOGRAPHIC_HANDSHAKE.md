# Cryptographic Handshake

## 1. Overview

The handshake combines two ML-KEM-768 exchanges with one X25519 exchange. Persistent ML-DSA-65 identity keys sign individual public-key and handshake-value messages. The two KEM shared secrets are assigned to opposite traffic directions; the X25519 shared secret contributes to both directions.

Every handshake begins with a fresh 32-byte value, `handshake_ctx`, chosen by the server. It is prefixed to every ML-DSA signature context and every HKDF `info` string, so signatures and derived keys are tied to one connection and a recorded handshake cannot be replayed (see section 5).

The current implementation establishes six values at each endpoint:

1. Sending AES-256-GCM key (32 bytes).
2. Receiving AES-256-GCM key (32 bytes).
3. Sending HMAC-SHA3-256 key (32 bytes).
4. Receiving HMAC-SHA3-256 key (32 bytes).
5. Sending initial record counter (64 bytes).
6. Receiving initial record counter (64 bytes).

This describes the implementation, not a formally reviewed handshake design.

## 2. Primitive and message sizes

| Value | Size |
|---|---:|
| ML-KEM-768 public key | 1,184 bytes |
| ML-KEM-768 ciphertext | 1,088 bytes |
| ML-KEM shared secret | 32 bytes |
| X25519 public key | 32 bytes |
| X25519 shared secret | 32 bytes |
| ML-DSA-65 public key | 1,952 bytes |
| ML-DSA-65 signature | 3,309 bytes |
| ML-DSA private seed loaded by the helper | 32 bytes |
| Per-peer salt | 16 bytes |
| Handshake binding value (`handshake_ctx`) | 32 bytes |
| Client identity token | 64 bytes |

## 3. Persistent identities and ephemeral key material

### Persistent ML-DSA identities

Each endpoint loads an ML-DSA-65 private seed from its local `keys/` directory. If the helper cannot read the expected seed, it treats the value as unavailable, generates a new keypair, and writes a new seed. The corresponding public key authenticates handshake messages.

The client keeps:

- Its private seed at `src/client/keys/self/mldsa_private.key`.
- Its device identity token at `src/client/keys/self/identity_token.key` after registration.
- The server's public-key pin at `src/client/keys/server/mldsa_public.key`.

The server keeps:

- Its private seed at `src/server/keys/self/mldsa_private.key`.
- Each registered client public key at `src/server/keys/clients/<token hex>/mldsa_public.key`.

The server reads a client's public-key file when the client reconnects; the current source does not maintain an in-memory public-key journal.

The server loads its seed at the start of every handshake, so the missing-or-unreadable-seed behavior described above applies to each incoming connection, not only to server start-up.

### ML-KEM and X25519 key lifetimes

The client calls `fetch_self_keys()` during each connection handshake. That helper generates a fresh client ML-KEM-768 keypair and fresh client X25519 keypair.

The server also calls `fetch_self_keys()` at the start of every `establish_symmetric_keys()` call, in a worker thread through `asyncio.to_thread`. Each call generates a fresh server ML-KEM-768 keypair and X25519 keypair. They are local variables of that handshake and are not stored on `TransportServer`, so no later connection can reuse them. Python does not guarantee secure erasure of the discarded values.

Generating keys per handshake is what the hybrid design intends, but it does not by itself justify a forward-secrecy claim. The ML-DSA identities are long-lived, there is no key-confirmation step, and the composition has not been reviewed.

## 4. Handshake binding value, server identity bootstrap and client device registration

### Handshake binding value

Before reading anything from the client, the server sends 32 bytes:

```text
handshake_ctx = SHA3-256(monotonic_ns (8 bytes, big-endian) || random_32_bytes)
```

The client reads these 32 bytes first. Both sides keep `handshake_ctx` for the whole handshake and use it as described in sections 5, 7 and 8. Because the server chooses a new value for each connection, a signature made for one connection does not verify on another.

### Server public-key bootstrap (TOFU)

After receiving `handshake_ctx`, the client tells the server whether it already has a local server public-key pin:

- `0x00`: the client has a stored pin.
- `0x01`: the client has no stored pin.

When the server receives `0x01`, it sends its 1,952-byte ML-DSA-65 public key. The client stores the received key for subsequent connections.

This is Trust On First Use (TOFU). The key received on the first connection is not authenticated by an independent certificate, fingerprint, or trusted provisioning mechanism. A network attacker who can interfere with first contact may substitute the key.

### Client device identity registration

If the client already has an identity token, it sends:

```text
0x01 || identity_token (64 bytes)
```

The server uses the token to locate the previously registered ML-DSA public key. An unknown token is rejected by closing the connection.

If the client has no token, it sends:

```text
0x00 || client_MLDSA_public_key (1,952 bytes)
```

The server creates a token:

```text
identity_token = SHA3-512(client_MLDSA_public_key)
```

The token is deterministic: the same public key always produces the same token. It is an identifier, not a secret. Tokens issued by earlier versions included 64 random bytes in the hash input; they remain valid because the server looks a token up by value.

It sends:

```text
identity_token (64 bytes) || signature (3,309 bytes)
```

The signature is made by the server's ML-DSA key with context:

```text
handshake_ctx || "SERVER ASSIGNED IDENTITY TOKEN"
```

The client verifies this signature using its server public-key pin and stores the token. The server stores the client's public key in a directory named after the token's hexadecimal representation. If that directory already exists, the existing record is left unchanged.

## 5. Signed handshake message sequence

Every signature context below is the 32-byte `handshake_ctx` followed by the ASCII label shown, written `handshake_ctx || "LABEL"`.

The order on the wire is: `handshake_ctx` (server to client), the server-key pin flag, the identity-token or registration exchange from section 4, and then messages 1 to 4.

### Message 1 — Client ML-KEM public key

The client sends:

```text
client_MLKEM_public_key (1,184 bytes)
|| MLDSA_signature (3,309 bytes)
```

The client signs the public key with its persistent ML-DSA identity and context:

```text
handshake_ctx || "CLIENT MLKEM768PublicKey"
```

The server verifies the signature using the public key registered for the device identity token.

### Message 2 — Server ML-KEM public key

The server sends:

```text
server_MLKEM_public_key (1,184 bytes)
|| MLDSA_signature (3,309 bytes)
```

The signature context is:

```text
handshake_ctx || "SERVER MLKEM768PublicKey"
```

The client verifies it with the pinned server identity key.

### Message 3 — Server handshake values

The server encapsulates to the client's ML-KEM public key, obtaining a server-to-client KEM secret **A** and ciphertext `ct_A`. It sends:

```text
ct_A (1,088 bytes)
|| server_X25519_public_key (32 bytes)
|| server_salt (16 bytes)
|| MLDSA_signature (3,309 bytes)
```

The signature context is:

```text
handshake_ctx || "SERVER HANDSHAKE VALUES"
```

The client verifies the signature, decapsulates `ct_A` to obtain **A**, and calculates:

```text
Z = X25519(client_X25519_private_key, server_X25519_public_key)
```

### Message 4 — Client handshake values

The client encapsulates to the server's ML-KEM public key, obtaining a client-to-server KEM secret **B** and ciphertext `ct_B`. It sends:

```text
ct_B (1,088 bytes)
|| client_X25519_public_key (32 bytes)
|| client_salt (16 bytes)
|| MLDSA_signature (3,309 bytes)
```

The signature context is:

```text
handshake_ctx || "CLIENT HANDSHAKE VALUES"
```

The server verifies the signature, decapsulates `ct_B` to obtain **B**, and calculates:

```text
Z = X25519(server_X25519_private_key, client_X25519_public_key)
```

Both endpoints derive matching directional material from **A**, **B**, **Z**, `server_salt`, and `client_salt`.

## 6. Hybrid secret mapping

| Symbol | Meaning | Established by |
|---|---|---|
| **A** | Server-to-client KEM shared secret | Server encapsulates to the client ML-KEM public key; client decapsulates `ct_A` |
| **B** | Client-to-server KEM shared secret | Client encapsulates to the server ML-KEM public key; server decapsulates `ct_B` |
| **Z** | Common X25519 shared secret | Both sides calculate the same X25519 result |

The key schedule uses `B \|\| Z` for client-to-server traffic and `A \|\| Z` for server-to-client traffic.

## 7. Client HKDF derivations

All lengths are in bytes. Each `info` entry is `handshake_ctx` followed by a literal ASCII label.

| Client value | HKDF hash | Output | Salt | Info | Input key material |
|---|---|---:|---|---|---|
| Sending AES | SHA3-256 | 32 | `client_salt` | `handshake_ctx \|\| CLIENT KEY` | `B \|\| Z` |
| Receiving AES | SHA3-256 | 32 | `server_salt` | `handshake_ctx \|\| SERVER KEY` | `A \|\| Z` |
| Sending HMAC | SHA3-512 | 32 | `client_salt \|\| server_salt` | `handshake_ctx \|\| CLIENT HMAC KEY` | `B \|\| Z` |
| Receiving HMAC | SHA3-512 | 32 | `server_salt \|\| client_salt` | `handshake_ctx \|\| SERVER HMAC KEY` | `A \|\| Z` |
| Sending counter | SHA3-512 | 64 | `client_salt \|\| server_salt` | `handshake_ctx \|\| CLIENT AAD COUNTER` | Client sending AES key |
| Receiving counter | SHA3-512 | 64 | `server_salt \|\| client_salt` | `handshake_ctx \|\| SERVER AAD COUNTER` | Client receiving AES key |

## 8. Server HKDF derivations

The server uses the reverse sending/receiving roles.

| Server value | HKDF hash | Output | Salt | Info | Input key material |
|---|---|---:|---|---|---|
| Sending AES | SHA3-256 | 32 | `server_salt` | `handshake_ctx \|\| SERVER KEY` | `A \|\| Z` |
| Receiving AES | SHA3-256 | 32 | `client_salt` | `handshake_ctx \|\| CLIENT KEY` | `B \|\| Z` |
| Sending HMAC | SHA3-512 | 32 | `server_salt \|\| client_salt` | `handshake_ctx \|\| SERVER HMAC KEY` | `A \|\| Z` |
| Receiving HMAC | SHA3-512 | 32 | `client_salt \|\| server_salt` | `handshake_ctx \|\| CLIENT HMAC KEY` | `B \|\| Z` |
| Sending counter | SHA3-512 | 64 | `server_salt \|\| client_salt` | `handshake_ctx \|\| SERVER AAD COUNTER` | Server sending AES key |
| Receiving counter | SHA3-512 | 64 | `client_salt \|\| server_salt` | `handshake_ctx \|\| CLIENT AAD COUNTER` | Server receiving AES key |

The directional correspondence is:

| Direction | Client state | Server state |
|---|---|---|
| Client → server | Sending AES/HMAC/counter | Receiving AES/HMAC/counter |
| Server → client | Receiving AES/HMAC/counter | Sending AES/HMAC/counter |

## 9. Authentication boundaries and open design work

The current code signs individual public keys and handshake-value payloads with distinct ML-DSA context strings, each prefixed with the server-chosen `handshake_ctx`, and mixes `handshake_ctx` into every HKDF derivation. This ties each signature and each set of keys to one connection. In testing, replaying a recorded client handshake against a live server was rejected on both the first-connection and reconnect paths.

The handshake still has no transcript-bound Finished message or explicit key-confirmation round trip. The full ordered transcript is not incorporated into a final confirmation value. Protocol version negotiation and downgrade handling are also not specified.

The first server-key bootstrap uses TOFU, not an independent trust anchor. The key-storage helper does not implement a hardened key store, explicit file permissions, key rotation, or secure erasure.

These are limitations of the current protocol implementation. They are not claims about the security of the underlying standardized primitives.
