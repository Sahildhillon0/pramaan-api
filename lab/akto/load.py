import json
import time
import urllib.error
import urllib.request
from http.cookiejar import CookieJar

BASE = "http://dashboard:8080"
jar = CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
token = ""


def post(path, body):
    global token
    request = urllib.request.Request(BASE + path, json.dumps(body).encode(), {"Content-Type": "application/json", "access-token": token})
    try:
        with opener.open(request, timeout=300) as r:
            token = r.headers.get("access-token") or token
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def ready(seconds=240):
    end = time.time() + seconds
    while time.time() < end:
        try:
            with urllib.request.urlopen(BASE + "/login", timeout=5) as r:
                if r.status == 200:
                    return True
        except OSError:
            time.sleep(2)
    return False


# a throwaway local account inside a closed network
LOGIN = {"email": "lab@example.com", "password": "Lab-Only-1234!", "invitationCode": ""}

if not ready():
    raise SystemExit("Akto did not start")
print("signup", post("/signup-email", LOGIN)[0])
print("login", post("/auth/login", {"username": LOGIN["email"], "password": LOGIN["password"]})[0], bool(token), [c.name for c in jar])
entries = json.load(open("/traffic.har", encoding="utf-8"))["log"]["entries"]
for i in range(0, len(entries), 400):
    part = {"log": {"version": "1.2", "creator": {"name": "lab", "version": "1"}, "entries": entries[i:i + 400]}}
    status, answer = post("/api/uploadHar", {"harString": json.dumps(part), "apiCollectionName": "paisabank"})
    print("upload", i, status, answer[:300])
