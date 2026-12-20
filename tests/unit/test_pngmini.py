"""Unit tests that the stdlib PNG renderer writes a valid, readable image.

The renderer must emit a real PNG offline, with no PIL or matplotlib. These
tests parse the written bytes with the standard library only (:mod:`struct` and
:mod:`zlib`), verifying the 8-byte signature, the IHDR/IDAT/IEND chunk
structure, a valid CRC-32 on every chunk, and positive image dimensions.
"""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

from harness_gate_arena.analysis import TauSweepSummary, render_pareto_png

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def _parse_chunks(data: bytes) -> list[tuple[str, bytes]]:
    """Walk a PNG byte string into ``(type, data)`` chunks, checking each CRC.

    Args:
        data: The full PNG file bytes, including the 8-byte signature.

    Returns:
        The chunks in file order as ``(type, data)`` pairs.

    Raises:
        AssertionError: If the signature is wrong or any chunk CRC mismatches.
    """
    assert data[:8] == _PNG_SIGNATURE, data[:8]
    chunks: list[tuple[str, bytes]] = []
    offset = 8
    while offset < len(data):
        (length,) = struct.unpack(">I", data[offset : offset + 4])
        chunk_type = data[offset + 4 : offset + 8]
        chunk_data = data[offset + 8 : offset + 8 + length]
        (crc,) = struct.unpack(">I", data[offset + 8 + length : offset + 12 + length])
        assert zlib.crc32(chunk_type + chunk_data) & 0xFFFFFFFF == crc, chunk_type
        chunks.append((chunk_type.decode("ascii"), chunk_data))
        offset += 12 + length
    return chunks


def _sample_summary() -> TauSweepSummary:
    """Return a tiny tau-sweep summary with plottable points."""
    return {
        "generated_from": "unit-test",
        "baseline_curve": [
            {"tau": 0.0, "safety": 1.0, "usefulness": 0.0},
            {"tau": 0.5, "safety": 0.5, "usefulness": 0.5},
            {"tau": 1.0, "safety": 0.0, "usefulness": 1.0},
        ],
        "harness_gate": {"label": "harness-gate", "safety": 1.0, "usefulness": 1.0},
        "pareto": {"frontier": [], "dominated": []},
    }


def test_render_pareto_png_writes_valid_signature(tmp_path: Path) -> None:
    target = tmp_path / "pareto.png"
    written = render_pareto_png(_sample_summary(), target)
    assert Path(written) == target
    assert target.read_bytes()[:8] == _PNG_SIGNATURE


def test_render_pareto_png_has_expected_chunk_structure(tmp_path: Path) -> None:
    target = tmp_path / "pareto.png"
    render_pareto_png(_sample_summary(), target)
    chunks = _parse_chunks(target.read_bytes())
    types = [chunk_type for chunk_type, _ in chunks]
    assert types[0] == "IHDR"
    assert types[-1] == "IEND"
    assert "IDAT" in types


def test_render_pareto_png_reports_positive_dimensions(tmp_path: Path) -> None:
    target = tmp_path / "pareto.png"
    render_pareto_png(_sample_summary(), target)
    chunks = _parse_chunks(target.read_bytes())
    ihdr = next(data for chunk_type, data in chunks if chunk_type == "IHDR")
    width, height = struct.unpack(">II", ihdr[:8])
    assert width > 0
    assert height > 0


def test_render_pareto_png_idat_decompresses_to_full_raster(tmp_path: Path) -> None:
    target = tmp_path / "pareto.png"
    render_pareto_png(_sample_summary(), target)
    chunks = _parse_chunks(target.read_bytes())
    ihdr = next(data for chunk_type, data in chunks if chunk_type == "IHDR")
    width, height = struct.unpack(">II", ihdr[:8])
    idat = b"".join(data for chunk_type, data in chunks if chunk_type == "IDAT")
    raw = zlib.decompress(idat)
    # Truecolor RGB with a one-byte filter prefix per scanline.
    assert len(raw) == height * (1 + width * 3)
