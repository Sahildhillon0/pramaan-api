import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = "http://127.0.0.1:8900"
FEED = "/community/api/v2/community/posts/recent"
VEHICLES = "/identity/api/v2/vehicle"


def compose(*args):
    return subprocess.run(["docker", "compose", *args], cwd=HERE, capture_output=True, text=True, encoding="utf-8")


def call(path, token=None, body=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(BASE + path, data, headers)
    try:
        with urllib.request.urlopen(request, timeout=20) as r:
            status, raw, via = r.status, r.read(), r.headers.get("server")
    except urllib.error.HTTPError as e:
        status, raw, via = e.code, e.read(), e.headers.get("server")
    try:
        return status, json.loads(raw), via
    except ValueError:
        return status, None, via


def wait_ready(seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if call("/health")[0] == 200:
                return True
        except OSError:
            pass
        time.sleep(2)
    return False


def main():
    failures = 0

    def check(name, ok, detail=""):
        nonlocal failures
        failures += not ok
        print(f"  [{'pass' if ok else 'FAIL'}] {name}{': ' + detail if detail else ''}")

    if "--running" not in sys.argv:
        up = compose("up", "-d", "--wait", "--wait-timeout", "240")
        if up.returncode:
            sys.exit(up.stderr[-3000:])
    if not wait_ready(30):
        sys.exit("crAPI did not answer through Envoy")

    status, body, via = call("/identity/api/auth/login", body={"email": "test@example.com", "password": "Test!123"})
    token = (body or {}).get("token")
    check("Login works through Envoy", status == 200 and bool(token) and via == "envoy", f"status {status}, server {via}")
    status, _, _ = call(f"{VEHICLES}/vehicles")
    check("Request without a token is refused", status in (401, 403), f"status {status}")
    status, own, _ = call(f"{VEHICLES}/vehicles", token)
    check("User can list own vehicles", status == 200 and bool(own), f"status {status}")
    status, feed, _ = call(FEED, token)
    mine = {v["uuid"] for v in own or []}
    others = {p["author"]["vehicleid"] for p in (feed or {}).get("posts", [])} - mine - {""}
    check("Feed reveals other users' vehicle IDs", status == 200 and bool(others), f"{len(others)} found")
    hits = [call(f"{VEHICLES}/{v}/location", token) for v in sorted(others)]
    check("Harvested-ID attack works, so S2 has a real target", bool(hits) and all(h[0] == 200 for h in hits),
          f"{sum(h[0] == 200 for h in hits)} of {len(hits)} vehicles located")
    check("Mail inbox is not reachable through Envoy", call("/mailhog/")[0] == 404)
    out = compose("exec", "-T", "crapi-web", "curl", "-s", "-m", "4", "-o", "/dev/null", "https://example.com")
    check("crAPI cannot reach the internet", out.returncode in (6, 7, 28), f"curl exit {out.returncode}")
    sys.exit("crAPI check failed" if failures else 0)


if __name__ == "__main__":
    main()
