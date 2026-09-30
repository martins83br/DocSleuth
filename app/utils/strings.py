from __future__ import annotations

import re

ASCII_RE = re.compile(rb"[\x20-\x7e]{5,}")


def extract_ascii_strings(data: bytes, limit: int = 200) -> list[str]:
    results = []

    for match in ASCII_RE.finditer(data):
        value = match.group().decode("ascii", errors="replace")

        if value not in results:
            results.append(value)

        if len(results) >= limit:
            break

    return results
