from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from server.database.helpers.main import EmailDatabase
from shared.transport import TransportSession
import shared.crypto as crypto_helpers
import asyncio
import shutil
import socket
import time
import sys
import os

keys_dir = os.path.dirname(os.path.dirname(__file__)) + "/keys/"

class TransportServer:
    def __init__(self, app_handler):
        self.app_handler = app_handler
        self.MAX_DATA_BYTES_PER_FRAME = 0xffffff - 16
        self.OFFLOAD_THRESHOLD = 1024 * 1024
        self.STREAM_END = b"\x00" * 3
        self.db_ctx = EmailDatabase(os.path.dirname(os.path.dirname(__file__)) + "/database/storage/email_system.db")
        self.connections: dict[bytes, TransportSession] = {}

    async def establish_symmetric_keys(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> bytes | None:
        mlkem_private_key, mlkem_public_key, x25519_private_key, x25519_public_key, mldsa_private_key, mldsa_public_key, _ = await asyncio.to_thread(crypto_helpers.fetch_self_keys, keys_dir + "self/")
        try:
            # Send a handshake binding value
            sha3_256_ctx = crypto_helpers.hashes.Hash(crypto_helpers.hashes.SHA3_256())
            sha3_256_ctx.update(time.monotonic_ns().to_bytes(8))
            sha3_256_ctx.update(os.urandom(32))
            handshake_ctx = sha3_256_ctx.finalize()
            writer.write(handshake_ctx)
            await writer.drain()

            if await reader.readexactly(1) == b"\x01":
                writer.write(mldsa_public_key.public_bytes_raw())
                await writer.drain()

            if await reader.readexactly(1) == b"\x01":
                client_identity_token = await reader.readexactly(64)
                print(f"LOG: Reconnect from {writer.get_extra_info('peername')}")
                try:
                    with open(keys_dir + "clients/" + client_identity_token.hex() + "/mldsa_public.key", "rb") as file:
                        client_mldsa_public_key = crypto_helpers.mldsa.MLDSA65PublicKey.from_public_bytes(file.read(1952))
                except FileNotFoundError:
                    print(f"WARNING: Unknown identity token, dropping {writer.get_extra_info('peername')}!")
                    writer.close()
                    await writer.wait_closed()
                    return
            else:
                print(f"LOG: Connection from {writer.get_extra_info('peername')}")
                client_mldsa_public_bytes = await reader.readexactly(1952)
                sha3_512_ctx = crypto_helpers.hashes.Hash(crypto_helpers.hashes.SHA3_512())
                sha3_512_ctx.update(client_mldsa_public_bytes)
                client_identity_token = sha3_512_ctx.finalize()

                writer.write(client_identity_token)
                writer.write(mldsa_private_key.sign(client_identity_token, handshake_ctx + b"SERVER ASSIGNED IDENTITY TOKEN"))
                await writer.drain()

                try:
                    os.makedirs(keys_dir + "clients/" + client_identity_token.hex())
                    with open(keys_dir + "clients/" + client_identity_token.hex() + "/mldsa_public.key", "wb") as file:
                        file.write(client_mldsa_public_bytes)
                except FileExistsError:
                    pass
                finally:
                    client_mldsa_public_key = crypto_helpers.mldsa.MLDSA65PublicKey.from_public_bytes(client_mldsa_public_bytes)

            payload = await reader.readexactly(1184 + 3309)
            try:
                client_mldsa_public_key.verify(payload[1184:], payload[:1184], handshake_ctx + b"CLIENT MLKEM768PublicKey")
                client_mlkem_public_key = crypto_helpers.mlkem.MLKEM768PublicKey.from_public_bytes(payload[:1184])
            except crypto_helpers.crypto_exceptions.InvalidSignature:
                print(f"CRITICAL: Signature verification failed while receiving client's mlkem public key, Dropping connection with {writer.get_extra_info("peername")}!")
                writer.close()
                await writer.wait_closed()
                return

            writer.write(mlkem_public_key.public_bytes_raw())
            writer.write(mldsa_private_key.sign(mlkem_public_key.public_bytes_raw(), handshake_ctx + b"SERVER MLKEM768PublicKey"))
            await writer.drain()

            mlkem_secret, mlkem_ciphertext = client_mlkem_public_key.encapsulate()
            salt = os.urandom(16)

            payload = mlkem_ciphertext + x25519_public_key.public_bytes_raw() + salt

            writer.write(payload)
            writer.write(mldsa_private_key.sign(payload, handshake_ctx + b"SERVER HANDSHAKE VALUES"))
            await writer.drain()

            payload = await reader.readexactly(1088 + 32 + 16 + 3309)
            try:
                client_mldsa_public_key.verify(payload[1088 + 32 + 16:], payload[:1088 + 32 + 16], handshake_ctx + b"CLIENT HANDSHAKE VALUES")
                client_mlkem_secret = mlkem_private_key.decapsulate(payload[:1088])
                x25519_shared_secret = x25519_private_key.exchange(crypto_helpers.x25519.X25519PublicKey.from_public_bytes(payload[1088:1088 + 32]))
                client_salt = payload[1088 + 32:1088 + 32 + 16]
            except crypto_helpers.crypto_exceptions.InvalidSignature:
                print(f"CRITICAL: Signature verification failed while receiving Server's Handshake Values, Dropping Connection!")
                writer.close()
                await writer.wait_closed()
                return

            rec_aes_hkdf_ctx = HKDF(crypto_helpers.hashes.SHA3_256(), 32, client_salt, handshake_ctx + b"CLIENT KEY")
            sen_aes_hkdf_ctx = HKDF(crypto_helpers.hashes.SHA3_256(), 32, salt, handshake_ctx + b"SERVER KEY")
            rec_hmac_hkdf_ctx = HKDF(crypto_helpers.hashes.SHA3_512(), 32, client_salt + salt, handshake_ctx + b"CLIENT HMAC KEY")
            sen_hmac_hkdf_ctx = HKDF(crypto_helpers.hashes.SHA3_512(), 32, salt + client_salt, handshake_ctx + b"SERVER HMAC KEY")
            rec_counter_hkdf_ctx = HKDF(crypto_helpers.hashes.SHA3_512(), 64, client_salt + salt, handshake_ctx + b"CLIENT AAD COUNTER")
            sen_counter_hkdf_ctx = HKDF(crypto_helpers.hashes.SHA3_512(), 64, salt + client_salt, handshake_ctx + b"SERVER AAD COUNTER")

            self.connections[client_identity_token] = TransportSession()
            connection_ctx = self.connections[client_identity_token]
            connection_ctx.reader = reader
            connection_ctx.writer = writer

            connection_ctx.sending_aes_key = sen_aes_hkdf_ctx.derive(mlkem_secret + x25519_shared_secret)
            connection_ctx.receiving_aes_key = rec_aes_hkdf_ctx.derive(client_mlkem_secret + x25519_shared_secret)
            connection_ctx.sending_hmac_key = sen_hmac_hkdf_ctx.derive(mlkem_secret + x25519_shared_secret)
            connection_ctx.receiving_hmac_key = rec_hmac_hkdf_ctx.derive(client_mlkem_secret + x25519_shared_secret)
            connection_ctx.sending_counter = sen_counter_hkdf_ctx.derive(connection_ctx.sending_aes_key)
            connection_ctx.receiving_counter = rec_counter_hkdf_ctx.derive(connection_ctx.receiving_aes_key)

            return client_identity_token

        except (ConnectionError, asyncio.IncompleteReadError):
            return

    async def end_stream(self, client_identity_token: bytes):
        connection_ctx = self.connections[client_identity_token]
        connection_ctx.sending_counter = (int.from_bytes(connection_ctx.sending_counter, "big") + 1).to_bytes(64, "big")
        connection_ctx.writer.write(self.STREAM_END)
        connection_ctx.writer.write(crypto_helpers.generate_hmac_signature(connection_ctx.sending_hmac_key, self.STREAM_END + connection_ctx.sending_counter))
        await connection_ctx.writer.drain()

    async def read_frame(self, client_identity_token: bytes) -> bytes | None:
        connection_ctx = self.connections[client_identity_token]
        header = await connection_ctx.reader.readexactly(3)
        signature = await connection_ctx.reader.readexactly(32)
        connection_ctx.receiving_counter = (int.from_bytes(connection_ctx.receiving_counter, "big") + 1).to_bytes(64, "big")
        crypto_helpers.verify_hmac_signature(connection_ctx.receiving_hmac_key, header + connection_ctx.receiving_counter, signature)
        if header == self.STREAM_END:
            return

        encrypted_frame = await connection_ctx.reader.readexactly(12 + int.from_bytes(header, "big"))

        if len(encrypted_frame) - 16 >= self.OFFLOAD_THRESHOLD:
            return await asyncio.to_thread(crypto_helpers.decrypt_payload, connection_ctx.receiving_aes_key, encrypted_frame, connection_ctx.receiving_counter)
        else:
            return crypto_helpers.decrypt_payload(connection_ctx.receiving_aes_key, encrypted_frame, connection_ctx.receiving_counter)

    async def write_frame(self, frame_data: bytes | bytearray, client_identity_token: bytes):
        connection_ctx = self.connections[client_identity_token]
        connection_ctx.sending_counter = (int.from_bytes(connection_ctx.sending_counter, "big") + 1).to_bytes(64, "big")
        if len(frame_data) >= self.OFFLOAD_THRESHOLD:
            encrypted_frame = await asyncio.to_thread(crypto_helpers.encrypt_payload, connection_ctx.sending_aes_key, frame_data, connection_ctx.sending_counter)
        else:
            encrypted_frame = crypto_helpers.encrypt_payload(connection_ctx.sending_aes_key, frame_data, connection_ctx.sending_counter)

        header = (len(encrypted_frame) - 12).to_bytes(3, "big")
        connection_ctx.writer.write(header)
        connection_ctx.writer.write(crypto_helpers.generate_hmac_signature(connection_ctx.sending_hmac_key, header + connection_ctx.sending_counter))
        connection_ctx.writer.write(encrypted_frame)
        await connection_ctx.writer.drain()

    async def handle_request(self, reader, writer):
        client_identity_token = await self.establish_symmetric_keys(reader, writer)
        if client_identity_token is None:
            return
        try:
            await self.app_handler(client_identity_token)
        except (asyncio.IncompleteReadError, ConnectionError):
            print(f"LOG: Client {self.connections[client_identity_token].writer.get_extra_info("peername")} disconnected")
        finally:
            session = self.connections[client_identity_token]
            if session is not None and session.writer is writer:  # don't delete a newer session
                del self.connections[client_identity_token]
            writer.close()
            await self.db_ctx.close()
