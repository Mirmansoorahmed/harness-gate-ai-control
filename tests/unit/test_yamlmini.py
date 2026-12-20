"""Unit tests for the vendored YAML-subset parser."""

from __future__ import annotations

import pytest

from harness_gate._yamlmini import YamlError, safe_load


def test_parses_nested_mapping_and_sequence() -> None:
    doc = "version: 2\nlogging:\n  enabled: true\nallow:\n  - a\n  - b\n"
    assert safe_load(doc) == {"version": 2, "logging": {"enabled": True}, "allow": ["a", "b"]}


def test_scalars_and_types() -> None:
    doc = "i: 3\nf: 1.5\nt: true\nf2: false\nn: null\ns: hello\nq: \"a: b\"\n"
    assert safe_load(doc) == {
        "i": 3,
        "f": 1.5,
        "t": True,
        "f2": False,
        "n": None,
        "s": "hello",
        "q": "a: b",
    }


def test_flow_sequence() -> None:
    assert safe_load("tags: [a, b, c]\n") == {"tags": ["a", "b", "c"]}


def test_comments_and_blank_lines_ignored() -> None:
    doc = "# header\n\nkey: value  # trailing\n"
    assert safe_load(doc) == {"key": "value"}


def test_tabs_rejected() -> None:
    with pytest.raises(YamlError):
        safe_load("a:\n\tb: 1\n")


def test_empty_document() -> None:
    assert safe_load("") is None
