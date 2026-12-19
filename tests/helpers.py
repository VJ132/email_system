import sys
import os

# The tests live next to src/, so make the project packages importable no matter where the tests are started from.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from client.transport.main import TransportClient
from server.transport.main import TransportServer
from shared.transport import TransportSession
import server.transport.main as server_transport
import client.transport.main as client_transport
import shared.crypto as crypto_helpers
import tempfile
import asyncio
import shutil
import time

# Byte ranges of every handshake message on the wire for a reconnect where the client already has the server pin and its identity token.
S2C_RECONNECT = {
    "handshake_ctx": (0, 32),
    "server_mlkem_public_key": (32, 1216),
    "server_mlkem_signature": (1216, 4525),
    "mlkem_ciphertext": (4525, 5613),
    "server_x25519_public_key": (5613, 5645),
    "server_salt": (5645, 5661),
    "server_handshake_signature": (5661, 8970)
}

C2S_RECONNECT = {
    "server_key_pin_flag": (0, 1),
    "identity_token_flag": (1, 2),
    "identity_token": (2, 66),
    "client_mlkem_public_key": (66, 1250),
    "client_mlkem_signature": (1250, 4559),
    "mlkem_ciphertext": (4559, 5647),
    "client_x25519_public_key": (5647, 5679),
    "client_salt": (5679, 5695),
    "client_handshake_signature": (5695, 9004)
}

# Total handshake sizes when a client connects for the first time (no server pin, no identity token).
S2C_FIRST_CONNECTION_SIZE = 32 + 1952 + 64 + 3309 + 1184 + 3309 + 1088 + 32 + 16 + 3309
C2S_FIRST_CONNECTION_SIZE = 1 + 1 + 1952 + 1184 + 3309 + 1088 + 32 + 16 + 3309

MAX_DATA_BYTES_PER_FRAME = 0xffffff - 16

def expect(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)

async def expect_raises(exception_types: tuple, awaitable, message: str) -> None:
    try:
        result = await awaitable
    except exception_types:
        return
    except Exception as error:
        raise AssertionError(f"{message} (raised {type(error).__name__} instead)")
    raise AssertionError(f"{message} (nothing was raised, returned {result!r:.60})")

async def wait_until(condition, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        await asyncio.sleep(0.01)
    return condition()

def read_file(path: str) -> bytes:
    with open(path, "rb") as file:
        return file.read()

def write_file(path: str, data: bytes) -> None:
    with open(path, "wb") as file:
        file.write(data)

def middle_of(layout_range: tuple) -> int:
    return layout_range[0] + (layout_range[1] - layout_range[0]) // 2

class FakeWriter:
    def __init__(self) -> None:
        self.data = bytearray()

    def write(self, data: bytes) -> None:
        self.data.extend(data)

    async def drain(self) -> None:
        return

    def close(self) -> None:
        return

    async def wait_closed(self) -> None:
        return

    def get_extra_info(self, name: str):
        return None

class Proxy:
    # A TCP proxy that records every byte in both directions and can flip bits at absolute stream offsets.
    def __init__(self, upstream_port: int) -> None:
        self.upstream_port = upstream_port
        self.flips = {"c2s": {}, "s2c": {}}
        self.recorded = {"c2s": bytearray(), "s2c": bytearray()}
        self.listener = None
        self.writers = []
        self.port = 0

    async def start(self) -> None:
        self.listener = await asyncio.start_server(self.handle_connection, "::1", 0)
        self.port = self.listener.sockets[0].getsockname()[1]

    async def handle_connection(self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter) -> None:
        upstream_reader, upstream_writer = await asyncio.open_connection("::1", self.upstream_port)
        self.writers.extend([client_writer, upstream_writer])
        await asyncio.gather(self.pump(client_reader, upstream_writer, "c2s"), self.pump(upstream_reader, client_writer, "s2c"))

    async def pump(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, direction: str) -> None:
        offset = 0
        try:
            while data := await reader.read(65536):
                self.recorded[direction].extend(data)
                modified = bytearray(data)
                for position, mask in self.flips[direction].items():
                    if offset <= position < offset + len(data):
                        modified[position - offset] ^= mask
                offset += len(data)
                writer.write(bytes(modified))
                await writer.drain()
        except (ConnectionError, asyncio.CancelledError):
            pass
        finally:
            writer.close()

    async def stop(self) -> None:
        for writer in self.writers:
            writer.close()
        if self.listener != None:
            self.listener.close()

class Harness:
    def __init__(self) -> None:
        self.root = tempfile.mkdtemp(prefix="email_system_tests_")
        self.server_dir = self.root + "/server/"
        self.server_ctx = None
        self.listener = None
        self.port = 0
        self.writers = []
        self.proxies = []
        self.loop_errors = []

    async def start(self) -> None:
        os.makedirs(self.server_dir + "self")
        os.makedirs(self.server_dir + "clients")
        server_transport.keys_dir = self.server_dir
        self.server_ctx = TransportServer(self.app_handler)
        self.listener = await asyncio.start_server(self.server_ctx.handle_request, "::1", 0)
        self.port = self.listener.sockets[0].getsockname()[1]
        asyncio.get_running_loop().set_exception_handler(self.on_loop_error)

    def on_loop_error(self, loop, context) -> None:
        self.loop_errors.append(context.get("exception") or context.get("message"))

    # Echoes every frame back and answers a stream terminator with a terminator.
    async def app_handler(self, client_identity_token: bytes) -> None:
        try:
            while True:
                frame = await self.server_ctx.read_frame(client_identity_token)
                if frame == None:
                    await self.server_ctx.end_stream(client_identity_token)
                else:
                    await self.server_ctx.write_frame(frame, client_identity_token)
        except (asyncio.IncompleteReadError, ConnectionError):
            return
        except Exception as error:
            self.loop_errors.append(error)

    def client_dir(self, name: str) -> str:
        path = self.root + "/client_" + name + "/"
        os.makedirs(path + "self", exist_ok=True)
        os.makedirs(path + "server", exist_ok=True)
        return path

    def token_of(self, name: str) -> bytes:
        return read_file(self.client_dir(name) + "self/identity_token.key")

    def client_public_key(self, name: str) -> bytes:
        seed = read_file(self.client_dir(name) + "self/mldsa_private.key")
        return crypto_helpers.mldsa.MLDSA65PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()

    def server_public_key(self) -> bytes:
        seed = read_file(self.server_dir + "self/mldsa_private.key")
        return crypto_helpers.mldsa.MLDSA65PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()

    async def start_proxy(self) -> Proxy:
        proxy_ctx = Proxy(self.port)
        await proxy_ctx.start()
        self.proxies.append(proxy_ctx)
        return proxy_ctx

    async def connect_client(self, name: str, port: int | None = None, timeout: float = 5.0) -> TransportClient:
        client_transport.keys_dir = self.client_dir(name)
        server_transport.keys_dir = self.server_dir
        reader, writer = await asyncio.open_connection("::1", port or self.port)
        self.writers.append(writer)
        client_ctx = TransportClient()
        client_ctx.ctx.reader = reader
        client_ctx.ctx.writer = writer
        await asyncio.wait_for(client_ctx.establish_symmetric_keys(), timeout)
        return client_ctx

    # Returns how a handshake ended instead of raising: ok, client_rejected, dropped or error:<type>.
    async def try_connect(self, name: str, port: int | None = None, timeout: float = 5.0) -> tuple:
        try:
            return "ok", await self.connect_client(name, port, timeout)
        except SystemExit:
            return "client_rejected", None
        except (asyncio.IncompleteReadError, ConnectionError):
            return "dropped", None
        except Exception as error:
            return "error:" + type(error).__name__, None

    async def close_client(self, client_ctx: TransportClient) -> None:
        client_ctx.ctx.writer.close()
        await wait_until(lambda: len(self.server_ctx.connections) == 0)

    async def channel_usable(self, client_ctx: TransportClient) -> bool:
        try:
            await client_ctx.write_frame(b"ping")
            return await asyncio.wait_for(client_ctx.read_frame(), 3) == b"ping"
        except Exception:
            return False

    async def stop(self) -> None:
        for writer in self.writers:
            writer.close()
        for proxy_ctx in self.proxies:
            await proxy_ctx.stop()
        if self.listener != None:
            self.listener.close()
        await asyncio.sleep(0.05)
        shutil.rmtree(self.root, ignore_errors=True)

class RecordPair:
    # A client and a server session wired together in memory with random keys, used to test the record layer without sockets.
    def __init__(self, harness_ctx: Harness) -> None:
        self.server_ctx = harness_ctx.server_ctx
        self.token = os.urandom(64)
        self.client_ctx = TransportClient()
        self.client_writer = FakeWriter()
        self.client_reader = asyncio.StreamReader()
        self.server_writer = FakeWriter()
        self.server_reader = asyncio.StreamReader()
        self.client_ctx.ctx.reader = self.client_reader
        self.client_ctx.ctx.writer = self.client_writer

        client_aes, server_aes = os.urandom(32), os.urandom(32)
        client_hmac, server_hmac = os.urandom(32), os.urandom(32)
        client_counter, server_counter = os.urandom(64), os.urandom(64)
        self.initial_client_counter = client_counter

        self.client_ctx.ctx.sending_aes_key = client_aes
        self.client_ctx.ctx.receiving_aes_key = server_aes
        self.client_ctx.ctx.sending_hmac_key = client_hmac
        self.client_ctx.ctx.receiving_hmac_key = server_hmac
        self.client_ctx.ctx.sending_counter = client_counter
        self.client_ctx.ctx.receiving_counter = server_counter

        session = TransportSession()
        session.reader = self.server_reader
        session.writer = self.server_writer
        session.sending_aes_key = server_aes
        session.receiving_aes_key = client_aes
        session.sending_hmac_key = server_hmac
        session.receiving_hmac_key = client_hmac
        session.sending_counter = server_counter
        session.receiving_counter = client_counter
        self.server_ctx.connections[self.token] = session

    async def client_write(self, payload: bytes) -> bytes:
        await self.client_ctx.write_frame(payload)
        wire = bytes(self.client_writer.data)
        self.client_writer.data.clear()
        return wire

    async def client_end_stream(self) -> bytes:
        await self.client_ctx.end_stream()
        wire = bytes(self.client_writer.data)
        self.client_writer.data.clear()
        return wire

    async def server_write(self, payload: bytes) -> bytes:
        await self.server_ctx.write_frame(payload, self.token)
        wire = bytes(self.server_writer.data)
        self.server_writer.data.clear()
        return wire

    def deliver_to_server(self, wire: bytes) -> None:
        self.server_reader.feed_data(wire)

    def deliver_to_client(self, wire: bytes) -> None:
        self.client_reader.feed_data(wire)

    async def server_read(self, timeout: float = 10.0) -> bytes | None:
        return await asyncio.wait_for(self.server_ctx.read_frame(self.token), timeout)

    async def client_read(self, timeout: float = 10.0) -> bytes | None:
        return await asyncio.wait_for(self.client_ctx.read_frame(), timeout)
