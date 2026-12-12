"""M6d: circuit breaker per upstream, deterministic clock (NFR-AVAIL-006)."""

from __future__ import annotations

import pytest

from mcpgw.dataplane.breaker import BreakerSettings, CircuitBreaker, State
from mcpgw.dataplane.egress import parse_retry_after


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def make(**kw: float) -> tuple[CircuitBreaker, Clock, list[tuple[State, State]]]:
    clock = Clock()
    seen: list[tuple[State, State]] = []
    settings = BreakerSettings(
        failure_threshold=int(kw.get("threshold", 3)),
        window_seconds=kw.get("window", 10.0),
        cooldown_seconds=kw.get("cooldown", 5.0),
        half_open_probes=int(kw.get("probes", 1)),
    )
    breaker = CircuitBreaker(
        "s", settings, clock, on_transition=lambda _s, old, new, _r: seen.append((old, new))
    )
    return breaker, clock, seen


def fail(b: CircuitBreaker, n: int = 1, retry_after: float | None = None) -> None:
    for _ in range(n):
        permit = b.acquire()
        assert permit is not None
        b.failure(permit, retry_after=retry_after, reason="HTTP 503")


@pytest.mark.req("NFR-AVAIL-006")
def test_opens_after_threshold_within_the_window() -> None:
    b, clock, seen = make()
    fail(b, 2)
    clock.now += 11  # the first two fall out of the rolling window
    fail(b, 2)
    assert b.state == "closed"
    fail(b)
    assert b.state == "open" and seen == [("closed", "open")]
    assert b.acquire() is None
    assert b.retry_after() == pytest.approx(5.0)


@pytest.mark.req("NFR-AVAIL-006")
def test_half_open_probe_closes_or_reopens() -> None:
    b, clock, seen = make()
    fail(b, 3)
    clock.now += 5
    assert b.retry_after() is None
    probe = b.acquire()
    assert probe is not None and probe.probe and b.state == "half_open"
    assert b.acquire() is None  # one probe at a time
    b.failure(probe, reason="timeout")
    assert b.state == "open"
    clock.now += 5
    probe = b.acquire()
    assert probe is not None
    b.success(probe)
    assert b.state == "closed"
    assert seen == [
        ("closed", "open"),
        ("open", "half_open"),
        ("half_open", "open"),
        ("open", "half_open"),
        ("half_open", "closed"),
    ]


@pytest.mark.req("NFR-AVAIL-006")
def test_retry_after_longer_than_cooldown_is_honoured() -> None:
    b, clock, _ = make()
    fail(b, 3, retry_after=60)
    clock.now += 30
    assert b.acquire() is None
    clock.now += 30
    assert b.acquire() is not None


@pytest.mark.req("NFR-AVAIL-006")
def test_successes_and_released_permits_never_open() -> None:
    b, _, _ = make(threshold=1)
    for _ in range(10):
        permit = b.acquire()
        assert permit is not None
        b.success(permit)
        b.failure(permit, reason="late")  # finished already: ignored
    assert b.state == "closed"


@pytest.mark.req("NFR-AVAIL-006")
def test_a_probe_that_never_reached_the_upstream_frees_its_slot() -> None:
    b, clock, _ = make()
    fail(b, 3)
    clock.now += 5
    probe = b.acquire()
    assert probe is not None
    b.release(probe)  # e.g. cancelled before forwarding
    assert b.state == "half_open" and b.acquire() is not None


def test_disabled_breaker_always_admits() -> None:
    b, _, _ = make(threshold=0)
    fail(b, 50)
    assert b.state == "closed" and b.retry_after() is None


def test_parse_retry_after() -> None:
    assert parse_retry_after("120") == 120
    assert parse_retry_after("99999") == 3600
    assert parse_retry_after("Wed, 21 Oct 2015 07:28:30 GMT", now=1445412480.0) == 30
    assert parse_retry_after("soon") is None
    assert parse_retry_after(None) is None
