from record_layer import TESTS as RECORD_LAYER_TESTS
from handshake import TESTS as HANDSHAKE_TESTS
from helpers import Harness
import contextlib
import asyncio
import time
import sys
import io

async def run_test(name: str, test_function, known_limitation: bool) -> tuple:
    harness_ctx = Harness()
    captured = io.StringIO()
    started = time.monotonic()
    status = "PASS"
    detail = ""

    try:
        with contextlib.redirect_stdout(captured):
            await harness_ctx.start()
            await asyncio.wait_for(test_function(harness_ctx), 120)
    except AssertionError as error:
        status = "FAIL"
        detail = str(error)
    except (Exception, SystemExit) as error:
        status = "FAIL"
        detail = f"{type(error).__name__}: {error}"
    finally:
        with contextlib.redirect_stdout(captured):
            await harness_ctx.stop()

    if known_limitation and status == "FAIL":
        status = "KNOWN"
    elif known_limitation and status == "PASS":
        status = "UNEXPECTED PASS"

    return status, detail, time.monotonic() - started

async def main() -> int:
    counts = {"PASS": 0, "FAIL": 0, "KNOWN": 0, "UNEXPECTED PASS": 0}

    for name, test_function, known_limitation in HANDSHAKE_TESTS + RECORD_LAYER_TESTS:
        status, detail, seconds = await run_test(name, test_function, known_limitation)
        counts[status] += 1
        print(f"{status}: {name} ({seconds:.2f}s)")
        if detail != "":
            print(f"    {detail}")

    print()
    print(f"RESULTS: {counts['PASS']} passed, {counts['FAIL']} failed, {counts['KNOWN']} known limitations, {counts['UNEXPECTED PASS']} unexpected passes")

    return 1 if counts["FAIL"] > 0 else 0

if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
