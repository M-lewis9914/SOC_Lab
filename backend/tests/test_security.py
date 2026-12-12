import time

from app.core.security import LoginThrottle, check_login, hash_password, safe_equals


def test_check_login():
    stored = hash_password("correct horse battery")
    assert check_login("correct horse battery", stored)
    assert not check_login("wrong", stored)
    assert not check_login("anything", None)
    assert not check_login("anything", "")


def test_unknown_user_costs_the_same_as_a_wrong_password():
    stored = hash_password("correct horse battery")

    def timed(fn, n=5):
        start = time.perf_counter()
        for _ in range(n):
            fn()
        return (time.perf_counter() - start) / n

    known = timed(lambda: check_login("wrong", stored))
    unknown = timed(lambda: check_login("wrong", None))
    assert unknown > known / 3


def test_safe_equals_handles_non_ascii():
    assert not safe_equals("tok\xe9n", "ingest-secret")
    assert safe_equals("tok\xe9n", "tok\xe9n")
    assert not safe_equals(None, "x")


def test_throttle_per_account():
    t = LoginThrottle(max_failures=3)
    for _ in range(3):
        assert not t.blocked("alice", "10.0.0.1")
        t.fail("alice", "10.0.0.1")
    assert t.blocked("alice", "10.0.0.1")
    assert not t.blocked("alice", "10.0.0.2")


def test_throttle_blocks_username_spraying_from_one_ip():
    t = LoginThrottle(max_failures=5, max_failures_per_ip=20)
    for i in range(20):
        t.fail(f"user{i}", "10.30.0.5")
    assert t.blocked("someone-new", "10.30.0.5")
    assert not t.blocked("someone-new", "10.30.0.6")


def test_successful_login_does_not_clear_the_ip_counter():
    t = LoginThrottle(max_failures=5, max_failures_per_ip=3)
    for i in range(3):
        t.fail(f"user{i}", "10.30.0.5")
    t.reset("user0", "10.30.0.5")
    assert t.blocked("user9", "10.30.0.5")


def test_throttle_memory_is_bounded():
    t = LoginThrottle(lockout_s=0, max_keys=50)
    for i in range(1000):
        t.fail(f"user{i}", f"10.0.{i // 250}.{i % 250}")
    assert len(t._fails) <= 52
