# Cryptographic Handshake

## 1. Overview

The handshake combines two ML-KEM-768 exchanges with one X25519 exchange. Persistent ML-DSA-65 identity keys sign individual public-key and handshake-value messages. The two KEM shared secrets are assigned to opposite traffic directions; the X25519 shared secret contributes to both directions.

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

### ML-KEM and X25519 key lifetimes

The client calls `fetch_self_keys()` during each connection handshake. That helper generates a fresh client ML-KEM-768 keypair and fresh client X25519 keypair.

The server calls `fetch_self_keys()` once in `TransportServer.__init__`. Consequently, its ML-KEM-768 and X25519 keypairs are generated once per server process and reused by all handshakes until that process exits. The server keys are therefore **not ephemeral per connection**, despite the intended hybrid-handshake structure. This is a significant limitation and should be corrected before making forward-secrecy claims.

## 4. Server identity bootstrap and client device registration

### Server public-key bootstrap (TOFU)

The client first tells the server whether it already has a local server public-key pin:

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
identity_token = SHA3-512(client_MLDSA_public_key || random_64_bytes)
```

It sends:

```text
identity_token (64 bytes) || signature (3,309 bytes)
```

The signature is made by the server's ML-DSA key with context:

```text
SERVER ASSIGNED IDENTITY TOKEN
```

The client verifies this signature using its server public-key pin and stores the token. The server stores the client's public key in a directory named after the token's hexadecimal representation.

## 5. Signed handshake message sequence

### Message 1 — Client ML-KEM public key

The client sends:

```text
client_MLKEM_public_key (1,184 bytes)
|| MLDSA_signature (3,309 bytes)
```

The client signs the public key with its persistent ML-DSA identity and context:

```text
CLIENT MLKEM768PublicKey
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
SERVER MLKEM768PublicKey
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
SERVER HANDSHAKE VALUES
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
CLIENT HANDSHAKE VALUES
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

The key schedule uses `B || Z` for client-to-server traffic and `A || Z` for server-to-client traffic.

## 7. Client HKDF derivations

All lengths are in bytes. The `info` entries are literal ASCII labels.

| Client value | HKDF hash | Output | Salt | Info | Input key material |
|---|---|---:|---|---|---|
| Sending AES | SHA3-256 | 32 | `client_salt` | `CLIENT KEY` | `B || Z` |
| Receiving AES | SHA3-256 | 32 | `server_salt` | `SERVER KEY` | `A || Z` |
| Sending HMAC | SHA3-512 | 32 | `client_salt || server_salt` | `CLIENT HMAC KEY` | `B || Z` |
| Receiving HMAC | SHA3-512 | 32 | `server_salt || client_salt` | `SERVER HMAC KEY` | `A || Z` |
| Sending counter | SHA3-512 | 64 | `client_salt || server_salt` | `CLIENT AAD COUNTER` | Client sending AES key |
| Receiving counter | SHA3-512 | 64 | `server_salt || client_salt` | `SERVER AAD COUNTER` | Client receiving AES key |

## 8. Server HKDF derivations

The server uses the reverse sending/receiving roles.

| Server value | HKDF hash | Output | Salt | Info | Input key material |
|---|---|---:|---|---|---|
| Sending AES | SHA3-256 | 32 | `server_salt` | `SERVER KEY` | `A || Z` |
| Receiving AES | SHA3-256 | 32 | `client_salt` | `CLIENT KEY` | `B || Z` |
| Sending HMAC | SHA3-512 | 32 | `server_salt || client_salt` | `SERVER HMAC KEY` | `A || Z` |
| Receiving HMAC | SHA3-512 | 32 | `client_salt || server_salt` | `CLIENT HMAC KEY` | `B || Z` |
| Sending counter | SHA3-512 | 64 | `server_salt || client_salt` | `SERVER AAD COUNTER` | Server sending AES key |
| Receiving counter | SHA3-512 | 64 | `client_salt || server_salt` | `CLIENT AAD COUNTER` | Server receiving AES key |

The directional correspondence is:

| Direction | Client state | Server state |
|---|---|---|
| Client → server | Sending AES/HMAC/counter | Receiving AES/HMAC/counter |
| Server → client | Receiving AES/HMAC/counter | Sending AES/HMAC/counter |

## 9. Authentication boundaries and open design work

The current code signs individual public keys and handshake-value payloads with distinct ML-DSA context strings. It does not include a transcript-bound Finished message or an explicit key-confirmation round trip. The full ordered handshake transcript is not incorporated into a final confirmation value. Protocol version negotiation and downgrade handling are also not specified.

The first server-key bootstrap uses TOFU, not an independent trust anchor. The server's ML-KEM and X25519 keys are reused across handshakes within one process. The key-storage helper does not implement a hardened key store, explicit file permissions, key rotation, or secure erasure.

These are limitations of the current protocol implementation. They are not claims about the security of the underlying standardized primitives.
