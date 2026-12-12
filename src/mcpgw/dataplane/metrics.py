"""Traffic-control metrics (OBS-006, OBS-001).

Instruments come from the OpenTelemetry API; without a configured SDK they are no-ops,
and the exporter (Azure Monitor) is wired with OBS-001. Labels stay low-cardinality:
server, scope type, reason and outcome. Agent and user detail goes to the audit log only.

:class:`TrafficMetrics` also keeps in-process totals, which the tests read.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from opentelemetry import metrics
from opentelemetry.metrics import CallbackOptions, Observation

from mcpgw.dataplane.breaker import STATE_VALUE, State

Labels = tuple[tuple[str, str], ...]


def _labels(**kw: str | None) -> Labels:
    return tuple(sorted((k, v) for k, v in kw.items() if v is not None))


@dataclass
class TrafficMetrics:
    breaker_states: Callable[[], dict[str, State]] = dict
    totals: Counter[tuple[str, Labels]] = field(default_factory=Counter[tuple[str, Labels]])
    inflight: Counter[str] = field(default_factory=Counter[str])

    def __post_init__(self) -> None:
        meter = metrics.get_meter("mcpgw")
        self._decisions = meter.create_counter(
            "mcpgw.admission.decisions", description="Admission outcomes of MCP requests"
        )
        self._inflight = meter.create_up_down_counter(
            "mcpgw.admission.leases", description="tools/call in flight (concurrency leases)"
        )
        self._store_latency = meter.create_histogram(
            "mcpgw.admission.store.duration", unit="s", description="Limit-store operation time"
        )
        self._store_errors = meter.create_counter(
            "mcpgw.admission.store.errors", description="Limit-store failures"
        )
        self._transitions = meter.create_counter(
            "mcpgw.breaker.transitions", description="Circuit breaker state changes"
        )
        meter.create_observable_gauge(
            "mcpgw.breaker.state",
            callbacks=[self._observe_breakers],
            description="0 closed, 1 half-open, 2 open",
        )

    def _count(self, name: str, labels: Labels, n: int = 1) -> None:
        self.totals[(name, labels)] += n

    def decision(self, outcome: str, *, scope: str | None = None, reason: str | None = None,
                 server: str | None = None) -> None:  # fmt: skip
        labels = _labels(outcome=outcome, scope=scope, reason=reason, server=server)
        self._decisions.add(1, dict(labels))
        self._count("decisions", labels)

    def lease(self, server: str, delta: int) -> None:
        self._inflight.add(delta, {"server": server})
        self.inflight[server] += delta

    def store(self, operation: str, seconds: float, *, ok: bool) -> None:
        labels = _labels(operation=operation, outcome="ok" if ok else "error")
        self._store_latency.record(seconds, dict(labels))
        if not ok:
            self._store_errors.add(1, {"operation": operation})
            self._count("store_errors", _labels(operation=operation))

    def transition(self, server: str, new: State) -> None:
        labels = _labels(server=server, to=new)
        self._transitions.add(1, dict(labels))
        self._count("breaker_transitions", labels)

    def _observe_breakers(self, _: CallbackOptions) -> Iterable[Observation]:
        for alias, state in self.breaker_states().items():
            yield Observation(STATE_VALUE[state], {"server": alias})

    def total(self, name: str, **labels: str) -> int:
        """Sum of a counter over every label set that contains ``labels`` (tests)."""
        want = set(labels.items())
        return sum(n for (k, ls), n in self.totals.items() if k == name and want <= set(ls))
