import json
import urllib.error
import urllib.request
import uuid

import check

VEHICLE = "/identity/api/v2/vehicle"
EXTRA = [(f"pramaan{n}@example.com", "Lab!12345", f"900000010{n}") for n in range(5)]


def call(method, path, token=None, body=None, request_id=None):
    headers = {"Content-Type": "application/json", "X-Forwarded-For": "10.61.0.9", "User-Agent": "crapi-app/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if request_id:
        headers["X-Request-Id"] = request_id
    request = urllib.request.Request(check.BASE + path, None if body is None else json.dumps(body).encode(), headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=20) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, None


def login(email, password):
    return ((call("POST", "/identity/api/auth/login", body={"email": email, "password": password})[1]) or {}).get("token")


def enrol():
    sql = "SELECT vin || ' ' || pincode FROM vehicle_details WHERE owner_id IS NULL ORDER BY id DESC"
    for email, password, number in EXTRA:
        if not login(email, password):
            call("POST", "/identity/api/auth/signup", body={"name": email.split("@")[0], "email": email, "number": number, "password": password})
        token = login(email, password)
        if call("GET", f"{VEHICLE}/vehicles", token)[1]:
            continue
        free = check.compose("exec", "-T", "postgresdb", "psql", "-U", "admin", "-d", "crapi", "-Atc", sql).stdout.split("\n")
        for line in filter(None, free):
            vin, pincode = line.split()
            if call("POST", f"{VEHICLE}/add_vehicle", token, {"vin": vin, "pincode": pincode})[0] == 200:
                break
    return [(email, password) for email, password, _ in EXTRA]


def harvest(email, password):
    token = login(email, password)
    mine = {v["uuid"] for v in call("GET", f"{VEHICLE}/vehicles", token)[1] or []}
    posts = (call("GET", "/community/api/v2/community/posts/recent", token)[1] or {}).get("posts", [])
    seen = sorted({p["author"]["vehicleid"] for p in posts} - mine - {""})
    ids = [str(uuid.uuid4()) for _ in seen]
    return {i: call("GET", f"{VEHICLE}/{v}/location", token, request_id=i)[0] for i, v in zip(ids, seen)}
