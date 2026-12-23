import json
import urllib.error
import urllib.request

USERS = [("adam007@example.com", "adam007!123"), ("pogba006@example.com", "pogba006!123"), ("robot001@example.com", "robot001!123"),
         ("test@example.com", "Test!123"), ("admin@example.com", "Admin!123")]


def replay(base, users=USERS):
    sent = 0

    def call(method, path, source, token=None, body=None):
        nonlocal sent
        sent += 1
        headers = {"Content-Type": "application/json", "X-Forwarded-For": source, "User-Agent": "crapi-app/1.0"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(base + path, None if body is None else json.dumps(body).encode(), headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=20) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            raw = e.read()
        try:
            return json.loads(raw)
        except ValueError:
            return {}

    for n, (email, password) in enumerate(users):
        ip = f"10.60.0.{n + 1}"
        token = call("POST", "/identity/api/auth/login", ip, body={"email": email, "password": password}).get("token")
        call("GET", "/identity/api/v2/user/dashboard", ip, token)
        for car in call("GET", "/identity/api/v2/vehicle/vehicles", ip, token) or []:
            call("GET", f"/identity/api/v2/vehicle/{car['uuid']}/location", ip, token)
            call("GET", f"/workshop/api/merchant/service_requests/{car['vin']}", ip, token)
        for post in call("GET", "/community/api/v2/community/posts/recent", ip, token).get("posts", [])[:2]:
            call("GET", f"/community/api/v2/community/posts/{post['id']}", ip, token)
        call("GET", "/workshop/api/shop/products", ip, token)
        order = call("POST", "/workshop/api/shop/orders", ip, token, {"product_id": 1, "quantity": 1}).get("id")
        if order:
            call("GET", f"/workshop/api/shop/orders/{order}", ip, token)
        call("GET", "/workshop/api/shop/orders/all", ip, token)
        call("GET", "/workshop/api/mechanic/", ip, token)
        call("POST", "/community/api/v2/coupon/validate-coupon", ip, token, {"coupon_code": "NOPE"})
        call("GET", "/community/home", ip)
        call("GET", "/identity/health_check", ip)
        call("GET", "/identity/api/auth/jwks.json", ip)
        call("GET", "/wp-login.php", ip)
    return sent
