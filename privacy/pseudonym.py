import base64
import hashlib
import hmac

PSEUDONYM_LENGTH = 22
MIN_KEY_BYTES = 32


def pseudonym(version: str, key: bytes, domain: str, value: str) -> str:
    if len(key) < MIN_KEY_BYTES:
        raise ValueError(f"pseudonym key must be at least {MIN_KEY_BYTES} bytes")
    message = domain.encode() + b"\x00" + value.strip(" \t\r\n").encode()
    digest = hmac.new(key, message, hashlib.sha256).digest()
    return f"{version}.{base64.urlsafe_b64encode(digest).decode()[:PSEUDONYM_LENGTH]}"
