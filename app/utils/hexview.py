from __future__ import annotations


def hex_preview(data: bytes, limit: int = 1024, width: int = 16) -> list[dict]:
    preview = data[:limit]
    rows = []

    for offset in range(0, len(preview), width):
        chunk = preview[offset : offset + width]

        rows.append(
            {
                "offset": f"{offset:08X}",
                "hex": " ".join(f"{byte:02X}" for byte in chunk),
                "ascii": "".join(
                    chr(byte) if 32 <= byte <= 126 else "."
                    for byte in chunk
                ),
            }
        )

    return rows
