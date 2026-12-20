"""Unit tests for the hash-chained audit log and WAL spool."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from harness_gate.audit import AuditLog, verify_chain
from harness_gate.models import AuditEvent


def test_chain_links_and_verifies(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    first = log.append(AuditEvent(activity="a"))
    second = log.append(AuditEvent(activity="b"))
    assert first["prev_hash"] == "0" * 64
    assert second["prev_hash"] == first["record_hash"]
    assert verify_chain(tmp_path / "audit.jsonl")


def test_tampering_breaks_chain(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.append(AuditEvent(activity="a"))
    log.append(AuditEvent(activity="b"))
    lines = path.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[0])
    record["detail"] = {"tampered": True}
    lines[0] = json.dumps(record, sort_keys=True, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert not verify_chain(path)


def test_pii_is_redacted_before_write(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.append(AuditEvent(activity="leak", detail={"note": "mail me at eve@example.com"}))
    body = path.read_text(encoding="utf-8")
    assert "eve@example.com" not in body
    assert "REDACTED" in body


def test_spool_on_sink_failure_then_flush(tmp_path: Path) -> None:
    state = {"fail": True}
    written: list[str] = []

    def flaky_sink(line: str) -> None:
        if state["fail"]:
            raise OSError("sink down")
        written.append(line)

    log = AuditLog(tmp_path / "audit.jsonl", sink=flaky_sink, spool_path=tmp_path / "wal")
    log.append(AuditEvent(activity="during-outage"))
    assert log.spool_depth == 1
    assert written == []

    state["fail"] = False
    flushed = log.flush_spool()
    assert flushed == 1
    assert log.spool_depth == 0
    assert len(written) == 1


def test_spool_quota_halts(tmp_path: Path) -> None:
    def always_fail(_line: str) -> None:
        raise OSError("sink down")

    log = AuditLog(
        tmp_path / "audit.jsonl",
        sink=always_fail,
        spool_path=tmp_path / "wal",
        spool_quota=1,
    )
    log.append(AuditEvent(activity="first"))
    with pytest.raises(RuntimeError):
        log.append(AuditEvent(activity="second"))
