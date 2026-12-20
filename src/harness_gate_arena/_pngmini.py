r"""A tiny, dependency-free PNG writer and scatter-plot rasterizer.

The arena must render ``results/pareto.png`` offline, where ``matplotlib`` is
not installed. This module vendors just enough of the PNG specification to emit
a real, valid, parseable image using only the standard library, mirroring the
vendored-stdlib pattern of :mod:`harness_gate._ed25519` and
:mod:`harness_gate._yamlmini`.

It produces a truecolor (RGB, 8 bits per channel) PNG:

* the 8-byte signature ``b"\\x89PNG\\r\\n\\x1a\\n"``;
* an ``IHDR`` chunk describing width, height, bit depth and color type;
* one ``IDAT`` chunk holding the raw scanlines (each prefixed with a filter
  byte of ``0``) compressed with the standard-library :mod:`zlib`;
* an ``IEND`` chunk.

Every chunk carries a CRC-32 over its type and data, computed with
:func:`zlib.crc32`, so the output passes a conforming PNG decoder's checks. A
small in-memory :class:`Canvas` rasterizes pixels, lines and a 5x7 bitmap font
so the chart carries readable axis labels without any font dependency.
"""

from __future__ import annotations

import struct
import zlib

__all__ = ["Canvas", "write_png"]

# The fixed 8-byte PNG file signature.
_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

# One RGB pixel.
RGB = tuple[int, int, int]

# A minimal 5x7 bitmap font: each glyph is seven rows of a 5-bit pattern, drawn
# most-significant-bit first. Only the characters the chart labels need are
# defined; unknown characters render as blank space.
_FONT: dict[str, tuple[int, ...]] = {
    " ": (0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00),
    "0": (0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E),
    "1": (0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E),
    "2": (0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F),
    "3": (0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E),
    "4": (0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02),
    "5": (0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E),
    "6": (0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E),
    "7": (0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08),
    "8": (0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E),
    "9": (0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C),
    ".": (0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C),
    ":": (0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00),
    "-": (0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00),
    "A": (0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11),
    "B": (0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E),
    "E": (0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F),
    "F": (0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10),
    "G": (0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0E),
    "H": (0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11),
    "L": (0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F),
    "N": (0x11, 0x19, 0x1D, 0x17, 0x13, 0x11, 0x11),
    "P": (0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10),
    "R": (0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11),
    "S": (0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E),
    "T": (0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04),
    "U": (0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E),
    "Y": (0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04),
    "a": (0x00, 0x00, 0x0E, 0x01, 0x0F, 0x11, 0x0F),
    "e": (0x00, 0x00, 0x0E, 0x11, 0x1F, 0x10, 0x0E),
    "f": (0x06, 0x08, 0x1C, 0x08, 0x08, 0x08, 0x08),
    "g": (0x00, 0x0F, 0x11, 0x0F, 0x01, 0x11, 0x0E),
    "i": (0x04, 0x00, 0x0C, 0x04, 0x04, 0x04, 0x0E),
    "l": (0x0C, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E),
    "n": (0x00, 0x00, 0x16, 0x19, 0x11, 0x11, 0x11),
    "s": (0x00, 0x00, 0x0F, 0x10, 0x0E, 0x01, 0x1E),
    "t": (0x08, 0x08, 0x1C, 0x08, 0x08, 0x09, 0x06),
    "u": (0x00, 0x00, 0x11, 0x11, 0x11, 0x13, 0x0D),
}

_GLYPH_WIDTH = 5
_GLYPH_HEIGHT = 7


class Canvas:
    """A mutable RGB raster the chart is drawn onto before PNG encoding.

    Pixels are stored row-major as ``bytearray`` triples. The origin ``(0, 0)``
    is the top-left pixel, matching PNG scanline order; drawing helpers clip
    silently to the canvas bounds so callers need not range-check coordinates.

    Args:
        width: Image width in pixels (``>= 1``).
        height: Image height in pixels (``>= 1``).
        background: The fill color for every pixel, as an ``(r, g, b)`` triple.
    """

    def __init__(self, width: int, height: int, background: RGB = (255, 255, 255)) -> None:
        """Create a ``width`` x ``height`` canvas filled with ``background``."""
        if width < 1 or height < 1:
            raise ValueError("canvas dimensions must be positive")
        self.width = width
        self.height = height
        self._pixels = bytearray(bytes(background) * (width * height))

    def set_pixel(self, x: int, y: int, color: RGB) -> None:
        """Set the pixel at ``(x, y)`` to ``color``, clipping out-of-bounds."""
        if 0 <= x < self.width and 0 <= y < self.height:
            offset = (y * self.width + x) * 3
            self._pixels[offset : offset + 3] = bytes(color)

    def fill_rect(self, x: int, y: int, w: int, h: int, color: RGB) -> None:
        """Fill the ``w`` x ``h`` rectangle whose top-left is ``(x, y)``."""
        for dy in range(h):
            for dx in range(w):
                self.set_pixel(x + dx, y + dy, color)

    def draw_line(self, x0: int, y0: int, x1: int, y1: int, color: RGB) -> None:
        """Draw a line from ``(x0, y0)`` to ``(x1, y1)`` (Bresenham)."""
        dx = abs(x1 - x0)
        dy = -abs(y1 - y0)
        step_x = 1 if x0 < x1 else -1
        step_y = 1 if y0 < y1 else -1
        err = dx + dy
        while True:
            self.set_pixel(x0, y0, color)
            if x0 == x1 and y0 == y1:
                return
            err2 = 2 * err
            if err2 >= dy:
                err += dy
                x0 += step_x
            if err2 <= dx:
                err += dx
                y0 += step_y

    def draw_marker(self, x: int, y: int, radius: int, color: RGB) -> None:
        """Draw a filled square marker of half-width ``radius`` at ``(x, y)``."""
        self.fill_rect(x - radius, y - radius, 2 * radius + 1, 2 * radius + 1, color)

    def draw_text(self, x: int, y: int, text: str, color: RGB, scale: int = 1) -> None:
        """Render ``text`` with the bitmap font, top-left at ``(x, y)``.

        Args:
            x: Left pixel of the first glyph.
            y: Top pixel of the glyph row.
            text: The string to draw; unknown characters render as blanks.
            color: The glyph color.
            scale: Integer pixel magnification (``>= 1``).
        """
        cursor = x
        for char in text:
            glyph = _FONT.get(char, _FONT[" "])
            for row in range(_GLYPH_HEIGHT):
                bits = glyph[row]
                for col in range(_GLYPH_WIDTH):
                    if bits & (1 << (_GLYPH_WIDTH - 1 - col)):
                        self.fill_rect(
                            cursor + col * scale, y + row * scale, scale, scale, color
                        )
            cursor += (_GLYPH_WIDTH + 1) * scale

    def to_png_bytes(self) -> bytes:
        """Encode the canvas as the bytes of a valid truecolor PNG."""
        return _encode_png(self.width, self.height, self._pixels)


def _chunk(tag: bytes, data: bytes) -> bytes:
    """Return one length-prefixed, CRC-checked PNG chunk."""
    crc = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)


def _encode_png(width: int, height: int, pixels: bytes | bytearray) -> bytes:
    """Encode RGB ``pixels`` (row-major, 3 bytes each) as PNG bytes."""
    raw = bytearray()
    stride = width * 3
    for row in range(height):
        raw.append(0)  # filter type 0 (None) for this scanline
        raw.extend(pixels[row * stride : (row + 1) * stride])
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    compressed = zlib.compress(bytes(raw), 9)
    return b"".join(
        (
            _PNG_SIGNATURE,
            _chunk(b"IHDR", ihdr),
            _chunk(b"IDAT", compressed),
            _chunk(b"IEND", b""),
        )
    )


def write_png(path: str, canvas: Canvas) -> str:
    """Write ``canvas`` to ``path`` as a PNG file and return the path.

    Args:
        path: The output file path.
        canvas: The raster to encode.

    Returns:
        The written ``path`` as a string.
    """
    from pathlib import Path

    Path(path).write_bytes(canvas.to_png_bytes())
    return str(path)
