from helpers import S2C_FIRST_CONNECTION_SIZE, C2S_FIRST_CONNECTION_SIZE, S2C_RECONNECT, C2S_RECONNECT
from helpers import expect, expect_raises, wait_until, read_file, write_file, middle_of, Harness
import shared.crypto as crypto_helpers
import asyncio
import hashlib
import os

KEY_FIELDS = [
    ("sending_aes_key", "receiving_aes_key"),
    ("receiving_aes_key", "sending_aes_key"),
    ("sending_hmac_key", "receiving_hmac_key"),
    ("receiving_hmac_key", "sending_hmac_key"),
    ("sending_counter", "receiving_counter"),
    ("receiving_counter", "sending_counter")
]

# Registers a client, pins the server key and disconnects, so that later connections are reconnects.
async def register_and_disconnect(harness_ctx: Harness, name: str) -> bytes:
    client_ctx = await harness_ctx.connect_client(name)
    token = harness_ctx.token_of(name)
    await wait_until(lambda: token in harness_ctx.server_ctx.connections)
    await harness_ctx.close_client(client_ctx)
    return token

# Connects through a recording proxy as an existing client and returns the proxy, the client and the server session.
async def recorded_reconnect(harness_ctx: Harness, name: str) -> tuple:
    proxy_ctx = await harness_ctx.start_proxy()
    client_ctx = await harness_ctx.connect_client(name, proxy_ctx.port)
    token = harness_ctx.token_of(name)
    await wait_until(lambda: token in harness_ctx.server_ctx.connections)
    return proxy_ctx, client_ctx, harness_ctx.server_ctx.connections[token]

async def test_first_connection_wire_sizes(harness_ctx: Harness) -> None:
    proxy_ctx = await harness_ctx.start_proxy()
    await harness_ctx.connect_client("a", proxy_ctx.port)
    await wait_until(lambda: len(harness_ctx.server_ctx.connections) == 1)

    expect(len(proxy_ctx.recorded["s2c"]) == S2C_FIRST_CONNECTION_SIZE, f"server to client handshake was {len(proxy_ctx.recorded['s2c'])} bytes, expected {S2C_FIRST_CONNECTION_SIZE}")
    expect(len(proxy_ctx.recorded["c2s"]) == C2S_FIRST_CONNECTION_SIZE, f"client to server handshake was {len(proxy_ctx.recorded['c2s'])} bytes, expected {C2S_FIRST_CONNECTION_SIZE}")

async def test_reconnect_wire_sizes(harness_ctx: Harness) -> None:
    await register_and_disconnect(harness_ctx, "a")
    proxy_ctx, _, _ = await recorded_reconnect(harness_ctx, "a")

    expect(len(proxy_ctx.recorded["s2c"]) == S2C_RECONNECT["server_handshake_signature"][1], f"reconnect server to client handshake was {len(proxy_ctx.recorded['s2c'])} bytes")
    expect(len(proxy_ctx.recorded["c2s"]) == C2S_RECONNECT["client_handshake_signature"][1], f"reconnect client to server handshake was {len(proxy_ctx.recorded['c2s'])} bytes")

async def test_session_keys_match(harness_ctx: Harness) -> None:
    client_ctx = await harness_ctx.connect_client("a")
    token = harness_ctx.token_of("a")
    expect(await wait_until(lambda: token in harness_ctx.server_ctx.connections), "server never created a session")
    session = harness_ctx.server_ctx.connections[token]

    for client_field, session_field in KEY_FIELDS:
        expect(getattr(client_ctx.ctx, client_field) == getattr(session, session_field), f"client {client_field} does not equal server {session_field}")

    expect(len(client_ctx.ctx.sending_aes_key) == 32 and len(client_ctx.ctx.sending_hmac_key) == 32, "AES and HMAC keys must be 32 bytes")
    expect(len(client_ctx.ctx.sending_counter) == 64, "counters must be 64 bytes")

async def test_directional_keys_are_distinct(harness_ctx: Harness) -> None:
    client_ctx = await harness_ctx.connect_client("a")
    values = [client_ctx.ctx.sending_aes_key, client_ctx.ctx.receiving_aes_key, client_ctx.ctx.sending_hmac_key, client_ctx.ctx.receiving_hmac_key]

    expect(len(set(values)) == 4, "sending and receiving AES/HMAC keys must all be different")
    expect(client_ctx.ctx.sending_counter != client_ctx.ctx.receiving_counter, "sending and receiving counters must differ")

async def test_encrypted_echo_after_handshake(harness_ctx: Harness) -> None:
    client_ctx = await harness_ctx.connect_client("a")
    for payload in [b"hello", b"", os.urandom(5000)]:
        await client_ctx.write_frame(payload)
        echoed = await asyncio.wait_for(client_ctx.read_frame(), 5)
        expect(echoed == payload, "echoed frame differs from the frame that was sent")

    await client_ctx.end_stream()
    expect(await asyncio.wait_for(client_ctx.read_frame(), 5) == None, "stream terminator was not echoed as a terminator")

async def test_identity_token_is_hash_of_public_key(harness_ctx: Harness) -> None:
    await harness_ctx.connect_client("a")
    token = harness_ctx.token_of("a")
    public_key = harness_ctx.client_public_key("a")

    expect(token == hashlib.sha3_512(public_key).digest(), "identity token is not SHA3-512 of the client's ML-DSA public key")
    expect(read_file(harness_ctx.server_dir + "clients/" + token.hex() + "/mldsa_public.key") == public_key, "server stored a different public key than the client's")

async def test_same_key_gets_same_token(harness_ctx: Harness) -> None:
    await register_and_disconnect(harness_ctx, "a")
    token = harness_ctx.token_of("a")

    # Forget the token locally. The client then registers again with the same key and must receive the same token.
    os.remove(harness_ctx.client_dir("a") + "self/identity_token.key")
    await harness_ctx.connect_client("a")

    expect(harness_ctx.token_of("a") == token, "registering the same public key twice produced different tokens")

async def test_server_key_pinned_on_first_use(harness_ctx: Harness) -> None:
    proxy_ctx = await harness_ctx.start_proxy()
    client_ctx = await harness_ctx.connect_client("a", proxy_ctx.port)
    await harness_ctx.close_client(client_ctx)

    expect(proxy_ctx.recorded["c2s"][0] == 1, "first connection should tell the server that no pin exists (0x01)")
    expect(read_file(harness_ctx.client_dir("a") + "server/mldsa_public.key") == harness_ctx.server_public_key(), "pinned key differs from the server's real ML-DSA public key")

    second_proxy = await harness_ctx.start_proxy()
    await harness_ctx.connect_client("a", second_proxy.port)
    expect(second_proxy.recorded["c2s"][0] == 0, "reconnect should tell the server that a pin exists (0x00)")
    expect(len(second_proxy.recorded["s2c"]) == S2C_RECONNECT["server_handshake_signature"][1], "server resent its public key although the client had it pinned")

async def test_wrong_server_pin_is_rejected(harness_ctx: Harness) -> None:
    other_key = crypto_helpers.mldsa.MLDSA65PrivateKey.generate().public_key().public_bytes_raw()
    write_file(harness_ctx.client_dir("a") + "server/mldsa_public.key", other_key)

    result, _ = await harness_ctx.try_connect("a")
    expect(result == "client_rejected", f"client with a wrong server pin ended with: {result}")
    expect(not os.path.exists(harness_ctx.client_dir("a") + "self/identity_token.key"), "client stored an identity token signed by an unpinned server key")

async def test_handshake_ctx_is_unique_per_connection(harness_ctx: Harness) -> None:
    await register_and_disconnect(harness_ctx, "a")
    first_proxy, first_client, _ = await recorded_reconnect(harness_ctx, "a")
    await harness_ctx.close_client(first_client)
    second_proxy, _, _ = await recorded_reconnect(harness_ctx, "a")

    start, end = S2C_RECONNECT["handshake_ctx"]
    first_ctx = bytes(first_proxy.recorded["s2c"][start:end])
    second_ctx = bytes(second_proxy.recorded["s2c"][start:end])
    expect(len(first_ctx) == 32 and first_ctx != second_ctx, "handshake_ctx repeated across two connections")

async def test_server_keys_are_fresh_per_handshake(harness_ctx: Harness) -> None:
    await register_and_disconnect(harness_ctx, "a")
    first_proxy, first_client, _ = await recorded_reconnect(harness_ctx, "a")
    await harness_ctx.close_client(first_client)
    second_proxy, _, _ = await recorded_reconnect(harness_ctx, "a")

    for name in ["server_mlkem_public_key", "server_x25519_public_key", "server_salt"]:
        start, end = S2C_RECONNECT[name]
        expect(first_proxy.recorded["s2c"][start:end] != second_proxy.recorded["s2c"][start:end], f"{name} was identical in two handshakes")

async def test_reconnect_derives_new_keys(harness_ctx: Harness) -> None:
    first_client = await harness_ctx.connect_client("a")
    first_keys = [getattr(first_client.ctx, field) for field, _ in KEY_FIELDS]
    await harness_ctx.close_client(first_client)

    second_client = await harness_ctx.connect_client("a")
    second_keys = [getattr(second_client.ctx, field) for field, _ in KEY_FIELDS]
    for index, (field, _) in enumerate(KEY_FIELDS):
        expect(first_keys[index] != second_keys[index], f"{field} was reused by the next connection")

async def test_signature_domain_separation(harness_ctx: Harness) -> None:
    await register_and_disconnect(harness_ctx, "a")
    proxy_ctx, _, _ = await recorded_reconnect(harness_ctx, "a")
    server_key = crypto_helpers.mldsa.MLDSA65PublicKey.from_public_bytes(harness_ctx.server_public_key())
    stream = bytes(proxy_ctx.recorded["s2c"])

    handshake_ctx = stream[slice(*S2C_RECONNECT["handshake_ctx"])]
    mlkem_public_key = stream[slice(*S2C_RECONNECT["server_mlkem_public_key"])]
    mlkem_signature = stream[slice(*S2C_RECONNECT["server_mlkem_signature"])]
    values = stream[S2C_RECONNECT["mlkem_ciphertext"][0]:S2C_RECONNECT["server_salt"][1]]
    values_signature = stream[slice(*S2C_RECONNECT["server_handshake_signature"])]

    server_key.verify(mlkem_signature, mlkem_public_key, handshake_ctx + b"SERVER MLKEM768PublicKey")
    server_key.verify(values_signature, values, handshake_ctx + b"SERVER HANDSHAKE VALUES")

    wrong_contexts = [
        handshake_ctx + b"CLIENT MLKEM768PublicKey",
        handshake_ctx + b"SERVER HANDSHAKE VALUES",
        os.urandom(32) + b"SERVER MLKEM768PublicKey",
        b"SERVER MLKEM768PublicKey",
        b""
    ]
    for wrong_context in wrong_contexts:
        try:
            server_key.verify(mlkem_signature, mlkem_public_key, wrong_context)
        except crypto_helpers.crypto_exceptions.InvalidSignature:
            continue
        raise AssertionError(f"signature verified under the wrong context {wrong_context[32:]!r}")

    try:
        server_key.verify(values_signature, values, handshake_ctx + b"SERVER MLKEM768PublicKey")
    except crypto_helpers.crypto_exceptions.InvalidSignature:
        return
    raise AssertionError("handshake-values signature verified under the ML-KEM public key label")

async def test_server_to_client_tampering_is_rejected(harness_ctx: Harness) -> None:
    await register_and_disconnect(harness_ctx, "a")

    for name, layout_range in S2C_RECONNECT.items():
        proxy_ctx = await harness_ctx.start_proxy()
        proxy_ctx.flips["s2c"][middle_of(layout_range)] = 0x01

        result, client_ctx = await harness_ctx.try_connect("a", proxy_ctx.port)
        expect(result in ("client_rejected", "dropped"), f"flipping one bit of {name} was not detected (client result: {result})")
        expect(await wait_until(lambda: len(harness_ctx.server_ctx.connections) == 0), f"server created a session after {name} was tampered with")

async def test_client_to_server_tampering_is_rejected(harness_ctx: Harness) -> None:
    await register_and_disconnect(harness_ctx, "a")

    for name, layout_range in C2S_RECONNECT.items():
        proxy_ctx = await harness_ctx.start_proxy()
        proxy_ctx.flips["c2s"][middle_of(layout_range)] = 0x01

        result, client_ctx = await harness_ctx.try_connect("a", proxy_ctx.port)
        await asyncio.sleep(0.3)
        expect(len(harness_ctx.server_ctx.connections) == 0, f"server created a session after {name} was tampered with")
        if client_ctx != None:
            expect(not await harness_ctx.channel_usable(client_ctx), f"client channel worked after {name} was tampered with")

async def test_client_handshake_replay_is_rejected(harness_ctx: Harness) -> None:
    await register_and_disconnect(harness_ctx, "a")
    proxy_ctx, client_ctx, session = await recorded_reconnect(harness_ctx, "a")
    token = harness_ctx.token_of("a")
    recorded = bytes(proxy_ctx.recorded["c2s"])

    reader, writer = await asyncio.open_connection("::1", harness_ctx.port)
    harness_ctx.writers.append(writer)
    writer.write(recorded)
    await writer.drain()

    # The server must give up on the replay and close the connection.
    async def read_until_closed() -> None:
        while await reader.read(65536):
            pass
    await asyncio.wait_for(read_until_closed(), 10)

    expect(harness_ctx.server_ctx.connections.get(token) is session, "replaying a recorded client handshake replaced the live session")
    expect(await harness_ctx.channel_usable(client_ctx), "the original connection stopped working after the replay")

async def test_client_handshake_replay_creates_no_session(harness_ctx: Harness) -> None:
    await register_and_disconnect(harness_ctx, "a")
    proxy_ctx, client_ctx, _ = await recorded_reconnect(harness_ctx, "a")
    recorded = bytes(proxy_ctx.recorded["c2s"])
    await harness_ctx.close_client(client_ctx)

    reader, writer = await asyncio.open_connection("::1", harness_ctx.port)
    harness_ctx.writers.append(writer)
    writer.write(recorded)
    await writer.drain()
    await asyncio.sleep(1)

    expect(len(harness_ctx.server_ctx.connections) == 0, "a replayed handshake created a session after the original client left")

async def test_unknown_identity_token_is_dropped(harness_ctx: Harness) -> None:
    await register_and_disconnect(harness_ctx, "a")
    write_file(harness_ctx.client_dir("a") + "self/identity_token.key", os.urandom(64))

    result, _ = await harness_ctx.try_connect("a")
    expect(result == "dropped", f"client with an unknown token ended with: {result}")
    expect(len(harness_ctx.server_ctx.connections) == 0, "server created a session for an unknown token")

async def test_identity_token_cannot_be_used_by_another_key(harness_ctx: Harness) -> None:
    first_client = await harness_ctx.connect_client("a")
    token = harness_ctx.token_of("a")
    await wait_until(lambda: token in harness_ctx.server_ctx.connections)
    session = harness_ctx.server_ctx.connections[token]

    # Client b has its own signing key but presents the token that belongs to client a.
    write_file(harness_ctx.client_dir("b") + "server/mldsa_public.key", harness_ctx.server_public_key())
    write_file(harness_ctx.client_dir("b") + "self/identity_token.key", token)

    result, _ = await harness_ctx.try_connect("b")
    expect(result == "dropped", f"client b using client a's token ended with: {result}")
    expect(harness_ctx.server_ctx.connections.get(token) is session, "client b took over client a's session")
    expect(await harness_ctx.channel_usable(first_client), "client a's connection broke after the impersonation attempt")

async def test_replayed_server_handshake_is_detected_by_client(harness_ctx: Harness) -> None:
    await register_and_disconnect(harness_ctx, "a")
    proxy_ctx, first_client, _ = await recorded_reconnect(harness_ctx, "a")
    original_keys = [getattr(first_client.ctx, field) for field, _ in KEY_FIELDS]
    recorded = bytes(proxy_ctx.recorded["s2c"])
    await harness_ctx.close_client(first_client)

    # A fake server that answers every connection with the recorded server handshake.
    async def replayer(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(recorded)
        await writer.drain()
        await reader.read(65536)

    fake_server = await asyncio.start_server(replayer, "::1", 0)
    fake_port = fake_server.sockets[0].getsockname()[1]
    try:
        result, client_ctx = await harness_ctx.try_connect("a", fake_port)
    finally:
        fake_server.close()

    expect(result in ("client_rejected", "dropped"), f"client finished a handshake against a replayed server transcript (result: {result}); there is no key confirmation")

async def test_stalled_connection_does_not_block_other_clients(harness_ctx: Harness) -> None:
    reader, writer = await asyncio.open_connection("::1", harness_ctx.port)
    harness_ctx.writers.append(writer)

    client_ctx = await harness_ctx.connect_client("a")
    expect(await harness_ctx.channel_usable(client_ctx), "a client could not use the server while another connection stalled its handshake")

async def test_stalled_handshake_is_closed_by_server(harness_ctx: Harness) -> None:
    reader, writer = await asyncio.open_connection("::1", harness_ctx.port)
    harness_ctx.writers.append(writer)
    await reader.readexactly(32)

    # The connection sends nothing more. A server with handshake deadlines would close it.
    try:
        closed = await asyncio.wait_for(reader.read(1), 2) == b""
    except asyncio.TimeoutError:
        closed = False
    expect(closed, "the server kept an idle half-finished handshake open for more than 2 seconds")

async def test_garbage_handshake_does_not_crash_handler(harness_ctx: Harness) -> None:
    for garbage in [os.urandom(40000), b"\x00" * 40000, b"\xff" * 40000, b"\x01" + os.urandom(70), b""]:
        reader, writer = await asyncio.open_connection("::1", harness_ctx.port)
        harness_ctx.writers.append(writer)
        if garbage != b"":
            writer.write(garbage)
            await writer.drain()
        await asyncio.sleep(0.3)
        writer.close()

    await asyncio.sleep(0.5)
    expect(len(harness_ctx.server_ctx.connections) == 0, "garbage input created a session")
    expect(harness_ctx.loop_errors == [], f"garbage input caused unhandled exceptions in the server: {[type(error).__name__ for error in harness_ctx.loop_errors]}")

async def test_registration_is_stored_only_after_proof_of_key(harness_ctx: Harness) -> None:
    # An attacker offers a public key but never signs anything, so it has not proved that it holds the private key.
    reader, writer = await asyncio.open_connection("::1", harness_ctx.port)
    harness_ctx.writers.append(writer)
    await reader.readexactly(32)

    public_key = crypto_helpers.mldsa.MLDSA65PrivateKey.generate().public_key().public_bytes_raw()
    writer.write(b"\x00" + b"\x00" + public_key)
    await writer.drain()
    token = (await reader.readexactly(64 + 3309))[:64]
    writer.close()
    await asyncio.sleep(0.5)

    expect(not os.path.exists(harness_ctx.server_dir + "clients/" + token.hex()), "the server saved the client's public key before the client proved it holds the private key")

# Each entry is (name, function, known_limitation). A known limitation is a documented gap, so it is expected to fail.
TESTS = [
    ("handshake: first-connection wire sizes", test_first_connection_wire_sizes, False),
    ("handshake: reconnect wire sizes", test_reconnect_wire_sizes, False),
    ("handshake: both sides derive identical session keys", test_session_keys_match, False),
    ("handshake: sending and receiving keys are distinct", test_directional_keys_are_distinct, False),
    ("handshake: encrypted echo works after the handshake", test_encrypted_echo_after_handshake, False),
    ("handshake: identity token is SHA3-512 of the public key", test_identity_token_is_hash_of_public_key, False),
    ("handshake: the same key is given the same token again", test_same_key_gets_same_token, False),
    ("handshake: server key is pinned on first use", test_server_key_pinned_on_first_use, False),
    ("handshake: a wrong server pin is rejected", test_wrong_server_pin_is_rejected, False),
    ("handshake: handshake_ctx is unique per connection", test_handshake_ctx_is_unique_per_connection, False),
    ("handshake: server keys are fresh per handshake", test_server_keys_are_fresh_per_handshake, False),
    ("handshake: reconnect derives new keys", test_reconnect_derives_new_keys, False),
    ("handshake: signatures are domain separated", test_signature_domain_separation, False),
    ("handshake: server-to-client tampering is rejected", test_server_to_client_tampering_is_rejected, False),
    ("handshake: client-to-server tampering is rejected", test_client_to_server_tampering_is_rejected, False),
    ("handshake: replayed client handshake is rejected", test_client_handshake_replay_is_rejected, False),
    ("handshake: replayed client handshake creates no session", test_client_handshake_replay_creates_no_session, False),
    ("handshake: unknown identity token is dropped", test_unknown_identity_token_is_dropped, False),
    ("handshake: another key cannot use someone's token", test_identity_token_cannot_be_used_by_another_key, False),
    ("handshake: stalled connection does not block others", test_stalled_connection_does_not_block_other_clients, False),
    ("handshake: garbage input does not crash the handler", test_garbage_handshake_does_not_crash_handler, False),
    ("handshake: client detects a replayed server transcript", test_replayed_server_handshake_is_detected_by_client, True),
    ("handshake: server closes a stalled handshake", test_stalled_handshake_is_closed_by_server, True),
    ("handshake: registration is stored only after proof of key", test_registration_is_stored_only_after_proof_of_key, True)
]
