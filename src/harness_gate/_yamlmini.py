"""A tiny, dependency-free YAML-subset parser.

The core library is standard-library only and cannot depend on ``PyYAML``.
The harness configuration files it must validate use a small, predictable
subset of YAML, so this module parses exactly that subset:

* block mappings with ``key: value`` pairs, nested by indentation;
* block sequences with ``- item`` entries (scalars or mappings);
* scalars: quoted or bare strings, integers, floats, booleans and ``null``;
* flow sequences written on one line as ``[a, b, c]``;
* ``#`` comments and blank lines.

It deliberately rejects anything outside this subset with :class:`YamlError`
rather than guessing, which keeps schema validation strict and predictable.
It is a parser only; it does not emit YAML.
"""

from __future__ import annotations

__all__ = ["YamlError", "safe_load"]

# A parsed YAML value: scalar, list or mapping, nested arbitrarily.
YamlValue = object


class YamlError(ValueError):
    """Raised when input is not within the supported YAML subset."""


def safe_load(text: str) -> YamlValue:
    """Parse a YAML-subset document and return Python data.

    Args:
        text: The document source.

    Returns:
        A ``dict``, ``list`` or scalar, mirroring the document structure.

    Raises:
        YamlError: If the document uses constructs outside the supported
            subset or is structurally invalid.
    """
    lines = _tokenize(text)
    if not lines:
        return None
    value, index = _parse_block(lines, 0, lines[0][0])
    if index != len(lines):
        raise YamlError(f"unexpected content at line {lines[index][2]}")
    return value


def _tokenize(text: str) -> list[tuple[int, str, int]]:
    """Return ``(indent, content, line_number)`` for each significant line."""
    out: list[tuple[int, str, int]] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        stripped = _strip_comment(raw)
        if not stripped.strip():
            continue
        leading = stripped[: len(stripped) - len(stripped.lstrip(" \t"))]
        if "\t" in leading:
            raise YamlError(f"tabs are not allowed for indentation (line {lineno})")
        indent = len(stripped) - len(stripped.lstrip(" "))
        out.append((indent, stripped.strip(), lineno))
    return out


def _strip_comment(line: str) -> str:
    """Remove a trailing ``#`` comment that sits outside quotes."""
    in_single = in_double = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or line[i - 1] in " \t":
                return line[:i]
    return line


def _parse_block(
    lines: list[tuple[int, str, int]], index: int, indent: int
) -> tuple[YamlValue, int]:
    """Parse a block (mapping or sequence) at the given indent level."""
    content = lines[index][1]
    if content.startswith("- "):
        return _parse_sequence(lines, index, indent)
    return _parse_mapping(lines, index, indent)


def _parse_sequence(
    lines: list[tuple[int, str, int]], index: int, indent: int
) -> tuple[list[YamlValue], int]:
    items: list[YamlValue] = []
    while index < len(lines):
        cur_indent, content, lineno = lines[index]
        if cur_indent < indent:
            break
        if cur_indent > indent or not content.startswith("- "):
            raise YamlError(f"invalid sequence item at line {lineno}")
        rest = content[2:].strip()
        if not rest:
            raise YamlError(f"empty sequence item at line {lineno}")
        if ":" in rest and not _is_quoted(rest):
            # Inline mapping start: treat the remainder as a nested mapping by
            # rewriting the line's indent to the column after "- ".
            nested = [(indent + 2, rest, lineno), *lines[index + 1 :]]
            value, consumed = _parse_mapping(nested, 0, indent + 2)
            items.append(value)
            index += consumed
        else:
            items.append(_parse_scalar(rest, lineno))
            index += 1
    return items, index


def _parse_mapping(
    lines: list[tuple[int, str, int]], index: int, indent: int
) -> tuple[dict[str, YamlValue], int]:
    mapping: dict[str, YamlValue] = {}
    while index < len(lines):
        cur_indent, content, lineno = lines[index]
        if cur_indent < indent:
            break
        if cur_indent > indent:
            raise YamlError(f"unexpected indentation at line {lineno}")
        if content.startswith("- "):
            break
        key, sep, value_text = content.partition(":")
        if not sep:
            raise YamlError(f"expected 'key: value' at line {lineno}")
        key = key.strip()
        if not key:
            raise YamlError(f"empty mapping key at line {lineno}")
        value_text = value_text.strip()
        if value_text:
            mapping[key] = _parse_scalar(value_text, lineno)
            index += 1
            continue
        # Nested block follows on subsequent, more-indented lines.
        if index + 1 < len(lines) and lines[index + 1][0] > indent:
            child_indent = lines[index + 1][0]
            value, index = _parse_block(lines, index + 1, child_indent)
            mapping[key] = value
        else:
            mapping[key] = None
            index += 1
    return mapping, index


def _is_quoted(text: str) -> bool:
    return len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'"


def _parse_scalar(text: str, lineno: int) -> YamlValue:
    """Convert a scalar token to a Python value."""
    if _is_quoted(text):
        return text[1:-1]
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part.strip(), lineno) for part in _split_flow(inner)]
    if text.startswith(("{", "[")):
        raise YamlError(f"unsupported flow construct at line {lineno}")
    lowered = text.lower()
    if lowered in ("null", "~"):
        return None
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        pass
    return text


def _split_flow(inner: str) -> list[str]:
    """Split a flow sequence body on commas outside quotes."""
    parts: list[str] = []
    buf: list[str] = []
    in_single = in_double = False
    for ch in inner:
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        if ch == "," and not in_single and not in_double:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf))
    return parts
