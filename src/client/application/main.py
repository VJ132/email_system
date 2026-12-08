from shared.application_responses import ApplicationServerResponses
from shared.application_requests import ApplicationClientRequests
from client.transport.main import TransportClient
from getpass import getpass
import asyncio

class EmailClient:
    def __init__(self, transport_ctx: TransportClient) -> None:
        self.session_id = None
        self.transport_ctx = transport_ctx
        self.email_headers: dict[str, int] = {"LOGIN": 0x01, "REGISTER": 0x02}

    async def try_to_login(self, email_id: bytes, password: bytes) -> bool:
        await self.transport_ctx.write_frame(ApplicationClientRequests.LOGIN + len(email_id).to_bytes(1, "big") + email_id + len(password).to_bytes(1, "big") + password)
        response = await self.transport_ctx.read_frame()
        if response != None and response[0:1] == ApplicationServerResponses.AUTH_SUCCESS:
            self.session_id = response[1:]
            return True
        return False

    async def try_to_register(self, email_id: bytes, password: bytes) -> bool:
        await self.transport_ctx.write_frame(ApplicationClientRequests.REGISTER + len(email_id).to_bytes(1, "big") + email_id + len(password).to_bytes(1, "big") + password)
        response = await self.transport_ctx.read_frame()
        if response != None and response[0:1] == ApplicationServerResponses.REGISTRATION_SUCCESS:
            self.session_id = response[1:]
            return True
        return False

    async def parse_and_exec(self):
        while True:
            command = input("> ")
            if command.lower() == "quit":
                self.session_id = None
                self.email_id = None
                self.transport_ctx.ctx.writer.close()
                await self.transport_ctx.ctx.writer.wait_closed()
                print("LOG: Exiting.")
                break

            elif command.lower() == "login":
                email_id = input("email: ").encode()
                password = getpass("password: ").encode()

                if len(email_id) > 0xff or len(password) > 0xff:
                    print(f"WARNING: Length of email and password cannot exceed {0xff}!")
                    continue

                if await self.try_to_login(email_id, password):
                    print("welcome back!")
                else:
                    print("incorrect credentials.")
                    continue

            elif command.lower() == "register":
                email_id = input("email: ").encode()
                password = getpass("password: ").encode()
                confirm = getpass("confirm: ").encode()

                if password != confirm:
                    print("passwords dont match!")
                    continue

                if len(email_id) > 0xff or len(password) > 0xff:
                    print(f"length of email and password cannot exceed {0xff}!")
                    continue

                if await self.try_to_register(email_id, password):
                    print("registration successful!")
                else:
                    print("email taken.")
                    continue
            else:
                print("command wasnt recognised")

async def main():
    transport_ctx = TransportClient()
    # try:
    await transport_ctx.connect()
    email_client_ctx = EmailClient(transport_ctx)
    print(f"WELCOME TO EMAIL SYSTEM, A CUSTOM EMAIL SYSTEM THAT USES PQC!")
    print("COMMANDS: register | login | quit")
    await email_client_ctx.parse_and_exec()
    # except asyncio.exceptions.IncompleteReadError:
    #     print(f"CRITICAL: Server dropped connection unexpecteadly.")
        # return
    # except ConnectionRefusedError:
        # print(f"WARNING: Could'nt connect to the server.")
        # return

if __name__ == "__main__":
    asyncio.run(main())
