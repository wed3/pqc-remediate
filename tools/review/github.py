"""Bounded GitHub reads; credentials stay in the acquiring process environment."""

from functools import lru_cache
import selectors
import subprocess
import time

from inputs import decode

REPO = "wed3/pqc-remediate"


def read(endpoint, limit=2 * 1024**2, timeout=45):
    process = subprocess.Popen(["gh", "api", "--hostname", "github.com", "-H", "Cache-Control: no-cache",
                                f"repos/{REPO}/{endpoint}"],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    data = bytearray()
    deadline = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise ValueError("GitHub read timeout")
                chunk = process.stdout.read1(min(65536, limit + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > limit:
                    raise ValueError("GitHub response budget exceeded")
        if process.wait(timeout=max(0.1, deadline - time.monotonic())):
            raise ValueError("GitHub read failed")
        return bytes(data)
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()
        process.stdout.close()


@lru_cache(maxsize=128)
def api(endpoint):
    return decode(read(endpoint))
