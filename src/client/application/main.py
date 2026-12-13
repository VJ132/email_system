from shared.application_responses import ApplicationServerResponses
from shared.application_requests import ApplicationClientRequests
from client.transport.main import TransportClient
from datetime import datetime
from getpass import getpass
import asyncio

class EmailClient:
    def __init__(self, transport_ctx: TransportClient) -> None:
        self.session_id = None
        self.email_id = None
        self.transport_ctx = transport_ctx

    async def try_to_login(self, email_id: bytes, password: bytes) -> bool:
        await self.transport_ctx.write_frame(ApplicationClientRequests.LOGIN + len(email_id).to_bytes(1, "big") + email_id + len(password).to_bytes(1, "big") + password)
        response = await self.transport_ctx.read_frame()
        if response != None and response[0:1] == ApplicationServerResponses.AUTH_SUCCESS:
            self.session_id = response[1:]
            self.email_id = email_id
            return True
        return False

    async def try_to_register(self, email_id: bytes, password: bytes) -> bool:
        await self.transport_ctx.write_frame(ApplicationClientRequests.REGISTER + len(email_id).to_bytes(1, "big") + email_id + len(password).to_bytes(1, "big") + password)
        response = await self.transport_ctx.read_frame()
        if response != None and response[0:1] == ApplicationServerResponses.REGISTRATION_SUCCESS:
            self.session_id = response[1:]
            self.email_id = email_id
            return True
        return False

    async def parse_and_exec(self):
        while True:
            command = input("> ").strip()
            if command.lower() == "quit":
                self.session_id = None
                self.email_id = None
                self.transport_ctx.ctx.writer.close()
                await self.transport_ctx.ctx.writer.wait_closed()
                print("LOG: Exiting.")
                break

            elif command.lower() == "login":
                email_id = input("email id: ").strip().encode()
                password = getpass("password: ").strip().encode()

                if len(email_id) > 0xff or len(password) > 0xff:
                    print(f"WARNING: Length of email and password cannot exceed {0xff}!")
                    continue

                if await self.try_to_login(email_id, password):
                    print("welcome back!")
                else:
                    print("incorrect credentials.")
                    continue

            elif command.lower() == "register":
                email_id = input("email id: ").strip().encode()
                password = getpass("password: ").strip().encode()
                confirm = getpass("confirm: ").strip().encode()

                if password != confirm:
                    print("passwords dont match!")
                    continue

                if len(email_id) > 0xff or len(password) > 0xff:
                    print(f"length of email id and password cannot exceed {0xff}!")
                    continue

                if await self.try_to_register(email_id, password):
                    print("registration successful!")
                else:
                    print("email taken.")
                    continue

            elif command.lower() == "send":
                if self.session_id == None or self.email_id == None:
                    print("not logged in!")
                    continue

                to_id = input("to: ").encode()
                if len(to_id) > 0xff:
                    print(f"length of email cannot exceed {0xff}!")
                    continue

                subject = input("subject: ").encode()
                if len(subject) > 0xffff:
                    print(f"length of subject cannot exceed {0xffff}!")
                    continue

                await self.transport_ctx.write_frame(ApplicationClientRequests.SEND_EMAIL + self.session_id)
                if await self.transport_ctx.read_frame() == ApplicationServerResponses.SESSION_EXPIRED:
                    print("session has expired, relogin.")
                    continue

                await self.transport_ctx.write_frame(len(to_id).to_bytes(1) + to_id + len(self.email_id).to_bytes() + self.email_id + len(subject).to_bytes(2) + subject)

                if await self.transport_ctx.read_frame() == ApplicationServerResponses.INVALID_FROM_ID:
                    print("you cannot impersonate someone else!")
                    continue

                if await self.transport_ctx.read_frame() == ApplicationServerResponses.NON_EXISTENT_PEER:
                    print(f"peer with email id {to_id.decode()} doesnt exist.")
                    continue

                # print("email body (press enter, type '.' on an empty line and press enter again to finish):", end="\r\n")
                # lines = []
                #
                # while True:
                #     line = input()
                #
                #     if line == ".":
                #         break
                #
                #     lines.append(line)
                #
                # body = "\n".join(lines).encode()
                #
                body = b"A" * 0xFFFFFF
                for i in range(0, len(body), self.transport_ctx.MAX_DATA_BYTES_PER_FRAME):
                    print(i)
                    await self.transport_ctx.write_frame(body[i:i+self.transport_ctx.MAX_DATA_BYTES_PER_FRAME])
                await self.transport_ctx.end_stream()
                print("sent!")

            elif command.lower()[:4] == "read":
                if self.session_id == None or self.email_id == None:
                    print("not logged in!")
                    continue


                await self.transport_ctx.write_frame(ApplicationClientRequests.READ_EMAIL + self.session_id + command[4:].encode())
                response = await self.transport_ctx.read_frame()

                if response == ApplicationServerResponses.SESSION_EXPIRED:
                    print("session has expired, relogin.")
                    continue

                if response != ApplicationServerResponses.SESSION_VALIDATED:
                    print("unexpected server response.")
                    continue

                if await self.transport_ctx.read_frame() == ApplicationServerResponses.INVALID_SEQUENCE_NUMBER:
                    print("sequence number is invalid.")
                    continue

                while (frame := await self.transport_ctx.read_frame()) != None:
                    print(frame.decode())

            elif command.lower() == "list":
                if self.session_id == None or self.email_id == None:
                    print("not logged in!")
                    continue

                await self.transport_ctx.write_frame(ApplicationClientRequests.FETCH_HEADERS + self.session_id)
                response = await self.transport_ctx.read_frame()

                if response == ApplicationServerResponses.SESSION_EXPIRED:
                    print("session has expired, relogin.")
                    continue

                if response != ApplicationServerResponses.SESSION_VALIDATED:
                    print("unexpected server response.")
                    continue

                sender_len = None
                sender = bytearray()
                subject_len_data = bytearray()
                subject_len = None
                subject = bytearray()
                sent_at = bytearray()
                malformed = False
                sequence = None
                sequence_data = bytearray()

                while (frame := await self.transport_ctx.read_frame()) is not None:
                    # Cannot resync after a bad record, just drain to the end of the stream.
                    if malformed:
                        continue

                    pos = 0
                    while pos < len(frame):
                        if sequence == None:
                            size = min(8 - len(sequence_data), len(frame) - pos)
                            sequence_data.extend(frame[pos:pos + size])
                            pos += size

                            if len(sequence_data) == 8:
                                sequence = int.from_bytes(sequence_data, "big")

                        elif sender_len == None:
                            sender_len = frame[pos]
                            pos += 1

                        elif len(sender) < sender_len:
                            size = min(sender_len - len(sender), len(frame) - pos)
                            sender.extend(frame[pos:pos + size])
                            pos += size

                        elif subject_len == None:
                            size = min(2 - len(subject_len_data), len(frame) - pos)
                            subject_len_data.extend(frame[pos:pos + size])
                            pos += size

                            if len(subject_len_data) == 2:
                                subject_len = int.from_bytes(subject_len_data, "big")

                        elif len(subject) < subject_len:
                            size = min(subject_len - len(subject), len(frame) - pos)
                            subject.extend(frame[pos:pos + size])
                            pos += size

                        else:
                            size = min(32 - len(sent_at), len(frame) - pos)
                            sent_at.extend(frame[pos:pos + size])
                            pos += size

                            if len(sent_at) == 32:
                                try:
                                    sent_text = sent_at.decode("ascii")
                                    datetime.fromisoformat(sent_text)
                                except ValueError:
                                    malformed = True
                                    break
                                print("No:", sequence, "| From:", sender.decode(errors="replace"), "| Subject:", subject.decode(errors="replace"), "| Sent:", sent_text)

                                sequence = None
                                sequence_data = bytearray()
                                sender_len = None
                                sender = bytearray()
                                subject_len_data = bytearray()
                                subject_len = None
                                subject = bytearray()
                                sent_at = bytearray()

                # A finished record resets everything, so a non-None sender_len here means the stream was cut mid-record.
                if malformed or sender_len != None:
                    print("malformed or truncated header stream.")
            else:
                print("command wasn't recognised.")

async def main():
    transport_ctx = TransportClient()
    try:
        await transport_ctx.connect()
        email_client_ctx = EmailClient(transport_ctx)
        print(f"WELCOME TO EMAIL SYSTEM, A CUSTOM EMAIL SYSTEM THAT USES PQC!")
        print("COMMANDS: register | login | send | list | read [n] | quit ")
        await email_client_ctx.parse_and_exec()
    except asyncio.exceptions.IncompleteReadError:
        print(f"CRITICAL: Server dropped connection unexpecteadly.")
        return
    except ConnectionRefusedError:
        print(f"WARNING: Could'nt connect to the server.")
        return

if __name__ == "__main__":
    asyncio.run(main())
