"""Hash-chained, PII-redacted audit log with a local write-ahead spool.

Every gate decision is appended as one JSON line. Each record carries the
SHA-256 ``prev_hash`` of the previous record and its own ``record_hash``,
forming a tamper-evident chain: altering any past record breaks every hash
after it. Records use OCSF-style fields (see :class:`~harness_gate.models.
AuditEvent`) so they drop straight into a SIEM.

If the primary sink raises when writing, the record is buffered to a local
write-ahead-log (WAL) spool instead of being lost, matching the fail-closed
availability design. :meth:`AuditLog.flush_spool` replays the spool once the
sink recovers.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .models import AuditEvent, sha256_hex
from .redaction import redact_mapping

__all__ = ["AuditLog", "verify_chain"]

# A sink takes one already-serialized JSON line and persists it.
Sink = Callable[[str], None]

_GENESIS_HASH = "0" * 64


class AuditLog:
    """Append-only hash-chained audit logger.

    Args:
        path: File the primary sink appends JSON lines to.
        sink: Optional custom sink. When omitted, lines are appended to
            ``path``. A sink that raises triggers the WAL spool.
        spool_path: File used to buffer records when the sink fails. Defaults
            to ``<path>.wal``.
        spool_quota: Maximum spooled records before :meth:`append` raises,
            matching the design rule to halt promotions if the spool overflows.
    """

    def __init__(
        self,
        path: Path,
        sink: Sink | None = None,
        spool_path: Path | None = None,
        spool_quota: int = 10_000,
    ) -> None:
        """Initialize the log and load the current chain head from ``path``."""
        self._path = Path(path)
        self._spool_path = Path(spool_path) if spool_path else self._path.with_suffix(".wal")
        self._sink = sink if sink is not None else self._default_sink
        self._spool_quota = spool_quota
        self._last_hash = self._recover_head()

    def _default_sink(self, line: str) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")

    def _recover_head(self) -> str:
        """Return the ``record_hash`` of the last persisted record, if any."""
        if not self._path.exists():
            return _GENESIS_HASH
        last = _GENESIS_HASH
        with self._path.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line:
                    last = str(json.loads(line)["record_hash"])
        return last

    @property
    def last_hash(self) -> str:
        """The ``record_hash`` of the most recently appended record."""
        return self._last_hash

    def append(self, event: AuditEvent) -> dict[str, Any]:
        """Redact, chain and persist ``event``; return the stored record.

        PII and secrets in the event payload are scrubbed before anything is
        written. The record's ``record_hash`` is computed over the canonical
        JSON of the redacted payload plus ``prev_hash``.

        Raises:
            RuntimeError: If the sink fails and the WAL spool is over quota.
        """
        payload, _ = redact_mapping(event.to_dict())
        record: dict[str, Any] = dict(payload)
        record["prev_hash"] = self._last_hash
        record_hash = self._hash_record(record)
        record["record_hash"] = record_hash
        line = json.dumps(record, sort_keys=True, separators=(",", ":"))
        try:
            self._sink(line)
        except Exception:  # noqa: BLE001 - any sink failure spools, never drops
            self._spool(line)
        self._last_hash = record_hash
        return record

    @staticmethod
    def _hash_record(record: dict[str, Any]) -> str:
        body = {k: v for k, v in record.items() if k != "record_hash"}
        return sha256_hex(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8"))

    def _spool(self, line: str) -> None:
        self._spool_path.parent.mkdir(parents=True, exist_ok=True)
        count = 0
        if self._spool_path.exists():
            count = sum(1 for _ in self._spool_path.open("r", encoding="utf-8"))
        if count >= self._spool_quota:
            raise RuntimeError("audit WAL spool over quota; halting promotions")
        with self._spool_path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")

    def flush_spool(self) -> int:
        """Replay spooled records to the sink; return how many were flushed.

        On any sink failure during replay the remaining records are kept in the
        spool so no data is lost.
        """
        if not self._spool_path.exists():
            return 0
        lines = [ln for ln in self._spool_path.read_text(encoding="utf-8").splitlines() if ln]
        flushed = 0
        for index, line in enumerate(lines):
            try:
                self._sink(line)
            except Exception:  # noqa: BLE001 - keep the unflushed tail in the spool
                remaining = lines[index:]
                self._spool_path.write_text("\n".join(remaining) + "\n", encoding="utf-8")
                return flushed
            flushed += 1
        self._spool_path.unlink()
        return flushed

    @property
    def spool_depth(self) -> int:
        """Number of records currently buffered in the WAL spool."""
        if not self._spool_path.exists():
            return 0
        return sum(1 for _ in self._spool_path.open("r", encoding="utf-8"))


def verify_chain(path: Path) -> bool:
    """Return ``True`` if the hash chain in ``path`` is intact.

    Checks that each record's ``prev_hash`` equals the previous record's
    ``record_hash`` and that every ``record_hash`` matches a recomputation over
    the record body.
    """
    prev = _GENESIS_HASH
    file_path = Path(path)
    if not file_path.exists():
        return True
    with file_path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            record = json.loads(line)
            if record.get("prev_hash") != prev:
                return False
            if AuditLog._hash_record(record) != record.get("record_hash"):
                return False
            prev = record["record_hash"]
    return True
