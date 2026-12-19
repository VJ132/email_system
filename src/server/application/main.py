from server.database.helpers.main import AuthenticationError, ClientNotFoundError, DuplicateClientError, EmailDatabase, EmailMetadata, EmailNotFoundError, EmailStateError, NewEmail, ValidationError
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
            byte_count = frame[i]
            start = i + 1
            end = start + byte_count

            ret.append(frame[start:end])
            i = end

        return (*ret, frame[i:])

    @staticmethod
    def serialize_metadata(metadata: "EmailMetadata") -> bytes:
        sequence = metadata.sequence
        from_len = len(metadata.from_bytes)
        subject_len = len(metadata.subject)
        sent_at = metadata.sent_at.encode("ascii")

        return (
            sequence.to_bytes(8, "big")
            + from_len.to_bytes(1, "big")
            + metadata.from_bytes
            + subject_len.to_bytes(2, "big")
            + metadata.subject
            + sent_at
        )

    def validate_session_expiry(self, session_id: bytes) -> bool:
        session = self.active_sessions.get(session_id)

        if session is None:
            return False

        if session.expiry <= time.monotonic():
            self.active_sessions.pop(session_id)
            return False

        return True

    async def handle_client(self, client_identity_token: bytes):
        while True:
            frame = await self.transport_ctx.read_frame(client_identity_token)
            if frame == None:
                continue

            if frame[0:1] == ApplicationClientRequests.LOGIN:
                try:
                    email_id, password, rest = self.split_data(frame[1:], 2)
                    mailbox_id = await self.db_ctx.authenticate(email_id, password)
                    session_id = self.generate_session_id(mailbox_id, password)

                    await self.transport_ctx.write_frame(ApplicationServerResponses.AUTH_SUCCESS + session_id, client_identity_token)
                    self.active_sessions[session_id] = Session(mailbox_id)
                except (AuthenticationError, IndexError):
                    await self.transport_ctx.write_frame(ApplicationServerResponses.INVALID_CREDS, client_identity_token)

            elif frame[0:1] == ApplicationClientRequests.REGISTER:
                try:
                    email_id, password, rest = self.split_data(frame[1:], 2)
                    mailbox_id = await self.db_ctx.create_client(email_id, password)
                    session_id = self.generate_session_id(mailbox_id, password)

                    await self.transport_ctx.write_frame(ApplicationServerResponses.REGISTRATION_SUCCESS + session_id, client_identity_token)
                    self.active_sessions[session_id] = Session(mailbox_id)
                except (DuplicateClientError, ValidationError, IndexError):
                    await self.transport_ctx.write_frame(ApplicationServerResponses.EMAIL_TAKEN, client_identity_token)

            elif frame[0:1] == ApplicationClientRequests.SEND_EMAIL:
                session_id = frame[1:33]
                # Lazy session expiry check.
                if not self.validate_session_expiry(session_id):
                    await self.transport_ctx.write_frame(ApplicationServerResponses.SESSION_EXPIRED, client_identity_token)
                else:
                    await self.transport_ctx.write_frame(ApplicationServerResponses.SESSION_VALIDATED, client_identity_token)
                    email_metadata = await self.transport_ctx.read_frame(client_identity_token)
                    if email_metadata == None: continue

                    to_id, from_id, rest = self.split_data(email_metadata, 2)
                    if self.db_ctx.mailbox_id_for(from_id) != self.active_sessions[session_id].mailbox_id:
                        await self.transport_ctx.write_frame(ApplicationServerResponses.INVALID_FROM_ID, client_identity_token)
                        continue

                    await self.transport_ctx.write_frame(ApplicationServerResponses.FROM_ID_VALIDATED, client_identity_token)

                    try:
                        new_email = await self.db_ctx.create_email(
                            self.db_ctx.mailbox_id_for(to_id),
                            from_id,
                            rest[2: 2 + int.from_bytes(rest[0:2])]
                        )
                        await self.transport_ctx.write_frame(ApplicationServerResponses.SEND_EMAIL_BODY, client_identity_token)
                    except (ClientNotFoundError, ValidationError):
                        await self.transport_ctx.write_frame(ApplicationServerResponses.NON_EXISTENT_PEER, client_identity_token)
                        continue

                    try:
                        while (frame := await self.transport_ctx.read_frame(client_identity_token)) != None:
                            await self.db_ctx.append_email_frame(new_email.email_rowid, frame)
                    except (EmailNotFoundError, EmailStateError):
                        await self.db_ctx.delete_email(new_email.email_rowid)
                        continue

                    await self.db_ctx.finalize_email(new_email.email_rowid)

            elif frame[0:1] == ApplicationClientRequests.FETCH_HEADERS:
                session_id = frame[1:33]
                # Lazy session expiry check.
                if not self.validate_session_expiry(session_id):
                    await self.transport_ctx.write_frame(ApplicationServerResponses.SESSION_EXPIRED, client_identity_token)
                    continue

                await self.transport_ctx.write_frame(ApplicationServerResponses.SESSION_VALIDATED, client_identity_token)

                out = bytearray()
                max_size = self.transport_ctx.MAX_DATA_BYTES_PER_FRAME

                try:
                    for metadata in await self.db_ctx.list_emails(self.active_sessions[session_id].mailbox_id, completed_only=True):
                        serialized = self.serialize_metadata(metadata)
                        offset = 0

                        while offset < len(serialized):
                            size = min(max_size - len(out), len(serialized) - offset)
                            out.extend(serialized[offset:offset + size])
                            offset += size

                            if len(out) == max_size:
                                await self.transport_ctx.write_frame(out, client_identity_token)
                                out.clear()

                    if out:
                        await self.transport_ctx.write_frame(out, client_identity_token)
                finally:
                    await self.transport_ctx.end_stream(client_identity_token)

            elif frame[0:1] == ApplicationClientRequests.READ_EMAIL:
                session_id = frame[1:33]
                if not self.validate_session_expiry(session_id):
                    await self.transport_ctx.write_frame(ApplicationServerResponses.SESSION_EXPIRED, client_identity_token)
                    continue

                await self.transport_ctx.write_frame(ApplicationServerResponses.SESSION_VALIDATED, client_identity_token)
                try:
                    sequence = int(frame[33:])
                    email_metadata = await self.db_ctx.get_email(self.active_sessions[session_id].mailbox_id, sequence)
                    if email_metadata.completed == 0:
                        raise EmailNotFoundError()
                    else:
                        await self.transport_ctx.write_frame(ApplicationServerResponses.STREAMING_EMAIL_BODY, client_identity_token)

                except (ValueError, EmailNotFoundError):
                    await self.transport_ctx.write_frame(ApplicationServerResponses.INVALID_SEQUENCE_NUMBER, client_identity_token)
                    continue

                await self.transport_ctx.write_frame(b"from: " + email_metadata.from_bytes + b"\nsubject: " + email_metadata.subject + b"\n", client_identity_token)

                async for frame in await self.db_ctx.iter_email_frames(email_metadata.email_rowid, require_completed=True):
                    await self.transport_ctx.write_frame(frame, client_identity_token)

                await self.transport_ctx.end_stream(client_identity_token)

    async def start_serving(self):
        server_ctx = await asyncio.start_server(self.transport_ctx.handle_request, "::", 6969, family = socket.AF_INET6)
        print(f"LOG: Serving forever.")
        try:
            async with server_ctx:
                await server_ctx.serve_forever()
        except (KeyboardInterrupt, asyncio.exceptions.CancelledError):
            print(f"\nLOG: Cleaning up and exiting.")
            server_ctx.close_clients()
            await self.db_ctx.close()

if __name__ == "__main__":
    email_server_ctx = EmailServer()
    asyncio.run(email_server_ctx.start_serving())
