from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass

N, R, P = 2**14, 8, 1


@dataclass(frozen=True)
class Principal:
    user: str
    role: str
    via: str


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=N, r=R, p=P, dklen=32)
    return f"scrypt:{N}:{R}:{P}:{base64.b64encode(salt).decode()}:{base64.b64encode(dk).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt_b64, hash_b64 = stored.replace("$", ":").split(":")
        if algo != "scrypt":
            return False
        dk = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt_b64), n=int(n), r=int(r), p=int(p),
                            dklen=len(base64.b64decode(hash_b64)))
        return hmac.compare_digest(dk, base64.b64decode(hash_b64))
    except (ValueError, TypeError):
        return False


_DUMMY_HASH = hash_password(secrets.token_hex(16))


def check_login(password: str, stored_hash: str | None) -> bool:
    if not stored_hash:
        verify_password(password, _DUMMY_HASH)
        return False
    return verify_password(password, stored_hash)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def safe_equals(a: str | None, b: str | None) -> bool:
    return secrets.compare_digest((a or "").encode(), (b or "").encode())


class LoginThrottle:

    def __init__(self, max_failures: int = 5, max_failures_per_ip: int = 20, lockout_s: int = 300,
                 max_keys: int = 10_000):
        self.max_failures, self.max_failures_per_ip = max_failures, max_failures_per_ip
        self.lockout_s, self.max_keys = lockout_s, max_keys
        self._fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _keys(user: str, ip: str) -> tuple[str, str]:
        return f"u:{user.lower()}|{ip}", f"ip:{ip}"

    def _recent(self, key: str, now: float) -> list[float]:
        recent = [t for t in self._fails.get(key, []) if now - t < self.lockout_s]
        if recent:
            self._fails[key] = recent
        else:
            self._fails.pop(key, None)
        return recent

    def blocked(self, user: str, ip: str) -> bool:
        user_key, ip_key = self._keys(user, ip)
        now = time.time()
        with self._lock:
            return (len(self._recent(user_key, now)) >= self.max_failures
                    or len(self._recent(ip_key, now)) >= self.max_failures_per_ip)

    def fail(self, user: str, ip: str) -> None:
        now = time.time()
        with self._lock:
            if len(self._fails) >= self.max_keys:
                for key in list(self._fails):
                    self._recent(key, now)
            for key in self._keys(user, ip):
                self._fails.setdefault(key, []).append(now)

    def reset(self, user: str, ip: str) -> None:
        with self._lock:
            self._fails.pop(self._keys(user, ip)[0], None)


def main() -> None:
    import getpass

    pw = getpass.getpass("password: ")
    if len(pw) < 12:
        raise SystemExit("use at least 12 characters")
    print(hash_password(pw))


if __name__ == "__main__":
    main()
