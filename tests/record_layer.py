from helpers import expect, expect_raises, wait_until, MAX_DATA_BYTES_PER_FRAME, RecordPair, Harness
import shared.crypto as crypto_helpers
import asyncio
import os

InvalidSignature = crypto_helpers.crypto_exceptions.InvalidSignature
InvalidTag = crypto_helpers.crypto_exceptions.InvalidTag

# Frame layout: header (3) | HMAC (32) | nonce (12) | ciphertext | tag (16).
HEADER_END = 3
HMAC_END = 35
NONCE_END = 47

def flip_bit(wire: bytes, position: int) -> bytes:
    modified = bytearray(wire)
    modified[position] ^= 0x01
    return bytes(modified)

async def test_frame_layout(harness_ctx: Harness) -> None:
    pair = RecordPair(harness_ctx)

    for size in [0, 1, 100, 5000]:
        wire = await pair.client_write(os.urandom(size))
        expect(len(wire) == 3 + 32 + 12 + size + 16, f"a {size} byte payload produced a {len(wire)} byte frame")
        expect(int.from_bytes(wire[:3], "big") == size + 16, f"header of a {size} byte payload was {int.from_bytes(wire[:3], 'big')}, expected {size + 16}")

async def test_roundtrip_sizes_both_directions(harness_ctx: Harness) -> None:
    pair = RecordPair(harness_ctx)

    # 1 MiB is where the server switches to a worker thread, so the sizes straddle that boundary.
    for size in [0, 1, 15, 16, 17, 1000, 65535, 65536, 1048575, 1048576, 1048577]:
        payload = os.urandom(size)

        pair.deliver_to_server(await pair.client_write(payload))
        received = await pair.server_read()
        expect(received == payload, f"client to server {size} bytes was corrupted")

        pair.deliver_to_client(await pair.server_write(payload))
        received = await pair.client_read()
        expect(received == payload, f"server to client {size} bytes was corrupted")

async def test_empty_frame_is_not_a_terminator(harness_ctx: Harness) -> None:
    pair = RecordPair(harness_ctx)

    pair.deliver_to_server(await pair.client_write(b""))
    received = await pair.server_read()
    expect(received == b"", f"an empty payload was read back as {received!r}, it must not look like the end of a stream")

async def test_stream_terminator(harness_ctx: Harness) -> None:
    pair = RecordPair(harness_ctx)

    pair.deliver_to_server(await pair.client_write(b"one"))
    pair.deliver_to_server(await pair.client_end_stream())
    pair.deliver_to_server(await pair.client_write(b"two"))

    expect(await pair.server_read() == b"one", "first frame was wrong")
    expect(await pair.server_read() == None, "terminator was not read as None")
    expect(await pair.server_read() == b"two", "a frame after the terminator was wrong")

async def test_counters_advance_by_one_per_frame(harness_ctx: Harness) -> None:
    pair = RecordPair(harness_ctx)
    start = int.from_bytes(pair.initial_client_counter, "big")

    for index in range(1, 6):
        pair.deliver_to_server(await pair.client_write(b"frame"))
        await pair.server_read()
        expect(int.from_bytes(pair.client_ctx.ctx.sending_counter, "big") == start + index, f"sender counter after {index} frames is wrong")
        expect(int.from_bytes(harness_ctx.server_ctx.connections[pair.token].receiving_counter, "big") == start + index, f"receiver counter after {index} frames is wrong")

    pair.deliver_to_server(await pair.client_end_stream())
    await pair.server_read()
    expect(int.from_bytes(pair.client_ctx.ctx.sending_counter, "big") == start + 6, "a stream terminator must consume one counter value")

async def test_header_tampering_is_rejected(harness_ctx: Harness) -> None:
    for position in range(3):
        pair = RecordPair(harness_ctx)
        wire = await pair.client_write(b"authenticated header")
        pair.deliver_to_server(flip_bit(wire, position))
        await expect_raises((InvalidSignature,), pair.server_read(), f"flipping a bit in header byte {position} was not detected")

async def test_hmac_tampering_is_rejected(harness_ctx: Harness) -> None:
    for position in [HEADER_END, HEADER_END + 15, HMAC_END - 1]:
        pair = RecordPair(harness_ctx)
        wire = await pair.client_write(b"authenticated header")
        pair.deliver_to_server(flip_bit(wire, position))
        await expect_raises((InvalidSignature,), pair.server_read(), f"flipping a bit in HMAC byte {position} was not detected")

async def test_payload_tampering_is_rejected(harness_ctx: Harness) -> None:
    payload = os.urandom(200)
    regions = {"nonce": HMAC_END + 5, "ciphertext": NONCE_END + 50, "tag": 3 + 32 + 12 + 200 + 8}

    for name, position in regions.items():
        pair = RecordPair(harness_ctx)
        wire = await pair.client_write(payload)
        pair.deliver_to_server(flip_bit(wire, position))
        await expect_raises((InvalidTag,), pair.server_read(), f"flipping a bit in the {name} was not detected")

async def test_truncated_frames_are_rejected(harness_ctx: Harness) -> None:
    for length in [0, 2, 3, 20, 34, 35, 46, 60, 100]:
        pair = RecordPair(harness_ctx)
        wire = await pair.client_write(b"x" * 100)
        pair.deliver_to_server(wire[:length])
        pair.server_reader.feed_eof()
        await expect_raises((asyncio.IncompleteReadError,), pair.server_read(), f"a frame cut after {length} bytes was not reported as incomplete")

async def test_replayed_frame_is_rejected(harness_ctx: Harness) -> None:
    pair = RecordPair(harness_ctx)
    wire = await pair.client_write(b"pay 100 to mallory")

    pair.deliver_to_server(wire)
    expect(await pair.server_read() == b"pay 100 to mallory", "the original frame was not accepted")

    pair.deliver_to_server(wire)
    await expect_raises((InvalidSignature,), pair.server_read(), "the same frame was accepted a second time")

async def test_reordered_frames_are_rejected(harness_ctx: Harness) -> None:
    pair = RecordPair(harness_ctx)
    first = await pair.client_write(b"first")
    second = await pair.client_write(b"second")

    pair.deliver_to_server(second)
    pair.deliver_to_server(first)
    await expect_raises((InvalidSignature,), pair.server_read(), "frames delivered out of order were accepted")

async def test_dropped_frame_is_detected(harness_ctx: Harness) -> None:
    pair = RecordPair(harness_ctx)
    await pair.client_write(b"first")
    second = await pair.client_write(b"second")

    pair.deliver_to_server(second)
    await expect_raises((InvalidSignature,), pair.server_read(), "a missing frame went unnoticed")

async def test_dropped_terminator_is_detected(harness_ctx: Harness) -> None:
    pair = RecordPair(harness_ctx)
    pair.deliver_to_server(await pair.client_write(b"body"))
    await pair.client_end_stream()
    after = await pair.client_write(b"next request")

    # An attacker removes the terminator so that the two streams run together.
    pair.deliver_to_server(after)
    expect(await pair.server_read() == b"body", "the first frame was not read")
    await expect_raises((InvalidSignature,), pair.server_read(), "removing the stream terminator went unnoticed")

async def test_reflected_frame_is_rejected(harness_ctx: Harness) -> None:
    pair = RecordPair(harness_ctx)
    wire = await pair.client_write(b"reflect me")

    pair.deliver_to_client(wire)
    await expect_raises((InvalidSignature,), pair.client_read(), "a client frame sent back to the client was accepted")

    pair = RecordPair(harness_ctx)
    wire = await pair.server_write(b"reflect me")
    pair.deliver_to_server(wire)
    await expect_raises((InvalidSignature,), pair.server_read(), "a server frame sent back to the server was accepted")

async def test_forged_terminator_is_rejected(harness_ctx: Harness) -> None:
    pair = RecordPair(harness_ctx)

    pair.deliver_to_server(b"\x00\x00\x00" + os.urandom(32))
    await expect_raises((InvalidSignature,), pair.server_read(), "a terminator with a random HMAC was accepted")

async def test_replayed_terminator_is_rejected(harness_ctx: Harness) -> None:
    pair = RecordPair(harness_ctx)
    terminator = await pair.client_end_stream()

    pair.deliver_to_server(terminator)
    expect(await pair.server_read() == None, "the terminator was not accepted the first time")

    pair.deliver_to_server(await pair.client_write(b"next"))
    expect(await pair.server_read() == b"next", "a frame after the terminator was not read")

    pair.deliver_to_server(terminator)
    await expect_raises((InvalidSignature,), pair.server_read(), "an old terminator was accepted again")

async def test_bad_hmac_is_rejected_before_the_body_is_read(harness_ctx: Harness) -> None:
    pair = RecordPair(harness_ctx)

    # The header claims a 16 MB body, but no body follows. The HMAC check must fail first instead of waiting for 16 MB.
    pair.deliver_to_server(b"\xff\xff\xff" + os.urandom(32))
    await expect_raises((InvalidSignature,), pair.server_read(timeout = 2), "a header with an invalid HMAC was not rejected immediately")

async def test_ciphertext_is_bound_to_the_counter(harness_ctx: Harness) -> None:
    key = os.urandom(32)
    counter = os.urandom(64)
    encrypted = crypto_helpers.encrypt_payload(key, b"bound to its counter", counter)

    expect(crypto_helpers.decrypt_payload(key, encrypted, counter) == b"bound to its counter", "decryption with the right counter failed")
    next_counter = (int.from_bytes(counter, "big") + 1).to_bytes(64, "big")
    try:
        crypto_helpers.decrypt_payload(key, encrypted, next_counter)
    except InvalidTag:
        return
    raise AssertionError("ciphertext decrypted under a different counter")

async def test_nonces_do_not_repeat(harness_ctx: Harness) -> None:
    key = os.urandom(32)
    nonces = set()

    for _ in range(20000):
        nonces.add(crypto_helpers.encrypt_payload(key, b"x", b"aad")[:12])
    expect(len(nonces) == 20000, f"{20000 - len(nonces)} nonces repeated within 20000 encryptions")

async def test_oversized_frame_leaves_the_session_usable(harness_ctx: Harness) -> None:
    pair = RecordPair(harness_ctx)

    # One byte over the largest frame the 24-bit header can describe.
    try:
        await pair.client_write(bytes(MAX_DATA_BYTES_PER_FRAME + 1))
    except Exception:
        pass
    pair.client_writer.data.clear()

    pair.deliver_to_server(await pair.client_write(b"a normal frame afterwards"))
    try:
        received = await pair.server_read()
    except InvalidSignature:
        raise AssertionError("after the oversized write failed, the next normal frame was rejected: the sender's counter had already advanced for a frame that was never sent")
    expect(received == b"a normal frame afterwards", "the frame after a rejected oversized write was corrupted")

async def test_echo_over_real_handshake_sizes(harness_ctx: Harness) -> None:
    client_ctx = await harness_ctx.connect_client("a")

    for size in [1, 1048575, 1048576, 1048577, 4 * 1024 * 1024]:
        payload = os.urandom(size)
        await client_ctx.write_frame(payload)
        echoed = await asyncio.wait_for(client_ctx.read_frame(), 30)
        expect(echoed == payload, f"a {size} byte frame was corrupted in the echo")

async def test_largest_frame_over_real_handshake(harness_ctx: Harness) -> None:
    client_ctx = await harness_ctx.connect_client("a")
    payload = os.urandom(MAX_DATA_BYTES_PER_FRAME)

    await client_ctx.write_frame(payload)
    echoed = await asyncio.wait_for(client_ctx.read_frame(), 60)
    expect(echoed == payload, "the largest frame (16,777,199 bytes) was corrupted in the echo")
    expect(await harness_ctx.channel_usable(client_ctx), "the connection stopped working after the largest frame")

async def test_many_small_frames_over_real_handshake(harness_ctx: Harness) -> None:
    client_ctx = await harness_ctx.connect_client("a")

    for index in range(300):
        payload = index.to_bytes(4, "big") + os.urandom(index % 50)
        await client_ctx.write_frame(payload)
        expect(await asyncio.wait_for(client_ctx.read_frame(), 5) == payload, f"frame {index} was corrupted")

# Each entry is (name, function, known_limitation). A known limitation is a documented gap, so it is expected to fail.
TESTS = [
    ("record layer: frame layout and header value", test_frame_layout, False),
    ("record layer: round trip across sizes, both directions", test_roundtrip_sizes_both_directions, False),
    ("record layer: an empty frame is not a terminator", test_empty_frame_is_not_a_terminator, False),
    ("record layer: stream terminator", test_stream_terminator, False),
    ("record layer: counters advance by one per frame", test_counters_advance_by_one_per_frame, False),
    ("record layer: header tampering is rejected", test_header_tampering_is_rejected, False),
    ("record layer: HMAC tampering is rejected", test_hmac_tampering_is_rejected, False),
    ("record layer: nonce, ciphertext and tag tampering is rejected", test_payload_tampering_is_rejected, False),
    ("record layer: truncated frames are rejected", test_truncated_frames_are_rejected, False),
    ("record layer: replayed frame is rejected", test_replayed_frame_is_rejected, False),
    ("record layer: reordered frames are rejected", test_reordered_frames_are_rejected, False),
    ("record layer: a dropped frame is detected", test_dropped_frame_is_detected, False),
    ("record layer: a dropped terminator is detected", test_dropped_terminator_is_detected, False),
    ("record layer: reflected frames are rejected", test_reflected_frame_is_rejected, False),
    ("record layer: forged terminator is rejected", test_forged_terminator_is_rejected, False),
    ("record layer: replayed terminator is rejected", test_replayed_terminator_is_rejected, False),
    ("record layer: bad HMAC is rejected before the body is read", test_bad_hmac_is_rejected_before_the_body_is_read, False),
    ("record layer: ciphertext is bound to its counter", test_ciphertext_is_bound_to_the_counter, False),
    ("record layer: nonces do not repeat", test_nonces_do_not_repeat, False),
    ("record layer: echo over a real handshake, sizes around 1 MiB", test_echo_over_real_handshake_sizes, False),
    ("record layer: largest frame over a real handshake", test_largest_frame_over_real_handshake, False),
    ("record layer: 300 small frames over a real handshake", test_many_small_frames_over_real_handshake, False),
    ("record layer: oversized write leaves the session usable", test_oversized_frame_leaves_the_session_usable, False)
]
