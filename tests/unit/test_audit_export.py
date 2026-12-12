"""Daily export of the audit hash chain to write-once storage (AUD-003, ADR 0012).

A directory stands in for the blob container in most tests; one test runs the same
export against a fake container over the Azure Blob REST calls the lab job makes.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import anyio
import httpx2
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mcpgw.audit.chain import GENESIS, link, verify
from mcpgw.audit.events import canonical_json
from mcpgw.audit.export import (
    EXPORT_SCHEMA,
    STORAGE_SCOPE,
    BlobContainerStore,
    BlobExists,
    DirectoryStore,
    export,
    verify_export,
)
from mcpgw.cli import main
from mcpgw.store.models import AuditChainHead
from tests.unit.test_audit_chain import event, lines, tamper, writer
from tests.unit.test_credentials import FakeCredential

pytestmark = pytest.mark.anyio

Sessions = async_sessionmaker[AsyncSession]


def soon() -> datetime:
    return datetime.now(UTC) + timedelta(seconds=5)


async def append(sessions: Sessions, count: int, start: int = 0) -> None:
    w, _, _ = writer(sessions)
    for i in range(start, start + count):
        w.sink.emit(event(i))
    assert await w.flush() == count


async def forge(sessions: Sessions, seq: int) -> None:
    """Change the line at ``seq`` and recompute every hash and the head: the database
    alone no longer shows it."""
    stored, previous = await lines(sessions), GENESIS
    stored[seq - 1] = stored[seq - 1].replace('"allow"', '"deny"')
    for n, line in enumerate(stored, start=1):
        previous = link(previous, line)
        await tamper(
            sessions,
            "UPDATE audit_record SET line = :line, hash = :hash WHERE seq = :seq",
            line=line,
            hash=previous,
            seq=n,
        )
    async with sessions() as s, s.begin():
        head = await s.get(AuditChainHead, 1)
        assert head is not None
        head.hash = previous
    assert (await verify(sessions)).ok


def manifest(root: Path, last_seq: int) -> dict[str, Any]:
    return json.loads((root / "manifests" / f"{last_seq:012d}.json").read_text())


@pytest.mark.req("AUD-003")
async def test_export_continues_from_the_last_manifest(audit_sql: Sessions, tmp_path: Path) -> None:
    store = DirectoryStore(tmp_path)
    await append(audit_sql, 3)
    past = datetime.now(UTC) - timedelta(days=1)
    nothing = await export(audit_sql, store, cutoff=past)  # all records are after the cutoff
    assert nothing.ok and nothing.exported == 0 and nothing.manifest is None

    first = await export(audit_sql, store, cutoff=soon(), instance="job")
    assert first.ok and (first.first_seq, first.last_seq, first.exported) == (1, 3, 3)
    await append(audit_sql, 2, start=3)
    second = await export(audit_sql, store, cutoff=soon())
    assert second.ok and (second.first_seq, second.last_seq) == (4, 5)
    assert (await export(audit_sql, store, cutoff=soon())).exported == 0

    m1, m2 = manifest(tmp_path, 3), manifest(tmp_path, 5)
    assert m1["schema"] == EXPORT_SCHEMA and m1["prev_hash"] == GENESIS
    assert m1["instance"] == "job" and m2["prev_hash"] == m1["last_hash"]
    expected = GENESIS
    for line in await lines(audit_sql):
        expected = link(expected, line)
    assert m2["last_hash"] == expected == (await verify(audit_sql)).last_hash

    segment = (tmp_path / m1["segment"]).read_text().splitlines()
    assert [json.loads(r)["seq"] for r in segment] == [1, 2, 3]
    assert json.loads(segment[0])["line"] == (await lines(audit_sql))[0]

    report = await verify_export(store)
    assert report.ok, report.problem
    assert (report.manifests, report.checked, report.last_hash) == (2, 5, expected)


@pytest.mark.req("AUD-003")
async def test_a_chain_rewritten_after_an_export_is_refused(
    audit_sql: Sessions, tmp_path: Path
) -> None:
    store = DirectoryStore(tmp_path)
    await append(audit_sql, 3)
    assert (await export(audit_sql, store, cutoff=soon())).ok

    await forge(audit_sql, 2)
    await append(audit_sql, 1, start=3)

    result = await export(audit_sql, store, cutoff=soon())
    assert not result.ok and "differs from the last export at seq 3" in (result.problem or "")
    assert (await verify_export(store)).ok  # the export itself is untouched


@pytest.mark.req("AUD-003")
async def test_verify_export_finds_changed_or_missing_blobs(
    audit_sql: Sessions, tmp_path: Path
) -> None:
    store = DirectoryStore(tmp_path)
    for start in (0, 2, 4):
        await append(audit_sql, 2, start=start)
        assert (await export(audit_sql, store, cutoff=soon())).ok
    assert (await verify_export(store)).ok

    seg = tmp_path / manifest(tmp_path, 4)["segment"]
    original = seg.read_bytes()
    seg.write_bytes(original.replace(b'\\"allow\\"', b'\\"deny\\"', 1))
    report = await verify_export(store)
    assert not report.ok and "SHA-256" in (report.problem or "") and report.last_seq == 2

    # Changed line with a matching SHA-256 in a rewritten manifest: the chain still breaks.
    m = manifest(tmp_path, 4)
    m["segment_sha256"] = hashlib.sha256(seg.read_bytes()).hexdigest()
    (tmp_path / "manifests" / f"{4:012d}.json").write_text(canonical_json(m))
    report = await verify_export(store)
    assert not report.ok and "hash mismatch at seq 3" in (report.problem or "")

    seg.write_bytes(original)
    (tmp_path / "manifests" / f"{4:012d}.json").unlink()
    report = await verify_export(store)
    assert not report.ok and "does not continue" in (report.problem or "")


class FakeContainer:
    """The Blob REST calls BlobContainerStore makes, with write-once semantics."""

    def __init__(self, page_size: int = 2) -> None:
        self.blobs: dict[str, bytes] = {}
        self.page_size = page_size
        self.requests: list[httpx2.Request] = []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        assert request.headers["Authorization"].startswith("Bearer ")
        assert request.headers["x-ms-version"]
        path = unquote(request.url.path)
        prefix = "/audit"
        if request.method == "GET" and request.url.params.get("comp") == "list":
            names = sorted(n for n in self.blobs if n.startswith(request.url.params["prefix"]))
            start = int(request.url.params.get("marker") or 0)
            page = names[start : start + self.page_size]
            more = start + self.page_size < len(names)
            marker = f"<NextMarker>{start + self.page_size}</NextMarker>" if more else ""
            body = "".join(f"<Blob><Name>{n}</Name></Blob>" for n in page)
            xml = f"<EnumerationResults><Blobs>{body}</Blobs>{marker}</EnumerationResults>"
            return httpx2.Response(200, text=xml)
        name = path.removeprefix(prefix + "/")
        if request.method == "GET":
            if name not in self.blobs:
                return httpx2.Response(404)
            return httpx2.Response(200, content=self.blobs[name])
        if request.method == "PUT":
            assert request.headers["If-None-Match"] == "*"
            assert request.headers["x-ms-blob-type"] == "BlockBlob"
            if name in self.blobs:
                return httpx2.Response(409)
            self.blobs[name] = request.content
            return httpx2.Response(201)
        return httpx2.Response(405)


@pytest.mark.req("AUD-003")
async def test_blob_container_store_is_write_once(audit_sql: Sessions) -> None:
    fake, cred = FakeContainer(), FakeCredential()
    store = BlobContainerStore(
        "https://stmcpgwx.blob.core.windows.net/audit",
        credential=cred,
        transport=httpx2.MockTransport(fake),
    )
    try:
        for start in (0, 2, 4):
            await append(audit_sql, 2, start=start)
            assert (await export(audit_sql, store, cutoff=soon())).ok
        assert sorted(fake.blobs) == sorted(
            [f"segments/{a:012d}-{b:012d}.jsonl" for a, b in ((1, 2), (3, 4), (5, 6))]
            + [f"manifests/{b:012d}.json" for b in (2, 4, 6)]
        )
        report = await verify_export(store)  # 3 manifests over 2 list pages
        assert report.ok and report.checked == 6
        assert set(cred.scopes) == {STORAGE_SCOPE}

        with pytest.raises(BlobExists):
            await store.create("manifests/000000000006.json", b"{}", "application/json")

        # A run that stopped after the segment: the next run reuses the same blob.
        await append(audit_sql, 1, start=6)
        result = await export(audit_sql, store, cutoff=soon())
        assert result.ok
        del fake.blobs["manifests/000000000007.json"]
        result = await export(audit_sql, store, cutoff=soon())
        assert result.ok and result.manifest == "manifests/000000000007.json"
        assert (await verify_export(store)).ok
    finally:
        await store.aclose()


@pytest.mark.req("AUD-003")
async def test_export_commands(
    audit_sql: Sessions, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    await append(audit_sql, 4)
    url = audit_sql.kw["bind"].url.render_as_string(hide_password=False)
    target = str(tmp_path / "export")
    cutoff = soon().isoformat()

    def run(*argv: str) -> tuple[int, dict[str, Any]]:
        code = main(list(argv))
        return code, json.loads(capsys.readouterr().out)

    code, out = await anyio.to_thread.run_sync(
        lambda: run("audit", "export", "--to", target, "--cutoff", cutoff, "--database-url", url)
    )
    assert code == 0 and out["exported"] == 4
    code, out = await anyio.to_thread.run_sync(lambda: run("audit", "verify-export", target))
    assert code == 0 and out["checked"] == 4
    code, out = await anyio.to_thread.run_sync(
        lambda: run("audit", "verify", "--export", target, "--database-url", url)
    )
    assert code == 0 and out["ok"]

    await forge(audit_sql, 2)
    code, out = await anyio.to_thread.run_sync(
        lambda: run("audit", "verify", "--export", target, "--database-url", url)
    )
    assert code == 1 and "anchor" in out["problem"]
