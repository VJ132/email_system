from server.database.helpers.main import AuthenticationError, DuplicateClientError, EmailDatabase
from shared.application_responses import ApplicationServerResponses
from shared.application_requests import ApplicationClientRequests
from cryptography.hazmat.primitives import hashes
from server.transport.main import TransportServer
import asyncio
import socket
import time
import os

class Session():
    def __init__(self, mailbox_id: bytes) -> None:
        self.expiry: float = time.monotonic() + 86400
        self.mailbox_id: bytes = mailbox_id

class EmailServer:
    def __init__(self) -> None:
        self.transport_ctx = TransportServer(self.handle_client)
        self.active_sessions: dict[bytes, Session] = {}
        self.db_ctx = EmailDatabase(os.path.dirname(os.path.dirname(__file__)) + "/database/storage/email_system.db")

    @staticmethod
    def generate_session_id(mailbox_id: bytes, password: bytes) -> bytes:
        sha3_256_ctx = hashes.Hash(hashes.SHA3_256())
        sha3_256_ctx.update(mailbox_id)
        sha3_256_ctx.update(password)
        sha3_256_ctx.update(os.urandom(64))
        return sha3_256_ctx.finalize()

    @staticmethod
    def split_data(frame: bytes, split_count: int) -> tuple[bytes, ...]:
        ret = []
        i = 0

        for _ in range(split_count):
            if i >= len(frame):
                raise ValueError("Missing length header")

            byte_count = frame[i]
            start = i + 1
            end = start + byte_count

            if end > len(frame):
                raise ValueError("Incomplete payload")

            ret.append(frame[start:end])
            i = end

        return (*ret, frame[i:])

    async def handle_client(self, client_identity_token: bytes):
        while True:
            frame = await self.transport_ctx.read_frame(client_identity_token)
            print(frame)
            if frame == None:
                continue

            if frame[0:1] == ApplicationClientRequests.LOGIN:
                email_id, password, rest = self.split_data(frame[1:], 2)
                try:
                    mailbox_id = self.db_ctx.authenticate(email_id, password)
                    session_id = self.generate_session_id(mailbox_id, password)

                    await self.transport_ctx.write_frame(ApplicationServerResponses.AUTH_SUCCESS + session_id, client_identity_token)
                    self.active_sessions[session_id] = Session(mailbox_id)
                except AuthenticationError:
                    await self.transport_ctx.write_frame(ApplicationServerResponses.INVALID_CREDS, client_identity_token)

            elif frame[0:1] == ApplicationClientRequests.REGISTER:
                email_id, password, rest = self.split_data(frame[1:], 2)
                try:
                    mailbox_id = self.db_ctx.create_client(email_id, password)
                    session_id = self.generate_session_id(mailbox_id, password)

                    await self.transport_ctx.write_frame(ApplicationServerResponses.REGISTRATION_SUCCESS + session_id, client_identity_token)
                    self.active_sessions[session_id] = Session(mailbox_id)
                except DuplicateClientError:
                    await self.transport_ctx.write_frame(ApplicationServerResponses.EMAIL_TAKEN, client_identity_token)
            elif frame[0:1] == ApplicationClientRequests.
    async def start_serving(self):
        server_ctx = await asyncio.start_server(self.transport_ctx.handle_request, "localhost", 6969, family = socket.AF_INET6)
        print(f"LOG: Serving forever.")
        async with server_ctx:
            await server_ctx.serve_forever()

if __name__ == "__main__":
    email_server_ctx = EmailServer()
    asyncio.run(email_server_ctx.start_serving())
