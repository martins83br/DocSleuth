from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

URL_RE = re.compile(
    rb"https?://[^\s<>\[\]{}\"']+",
    re.IGNORECASE,
)

EMAIL_RE = re.compile(
    rb"[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,63}",
    re.IGNORECASE,
)

IPV4_RE = re.compile(
    rb"(?<![\d.])"
    rb"(?:\d{1,3}\.){3}\d{1,3}"
    rb"(?![\d.])"
)

DOMAIN_RE = re.compile(
    rb"(?<![@A-Z0-9_-])"
    rb"(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+"
    rb"[A-Z]{2,63}"
    rb"(?![A-Z0-9_-])",
    re.IGNORECASE,
)

WINDOWS_PATH_RE = re.compile(
    rb"[A-Za-z]:\\(?:[^\\\r\n\x00]+\\)*"
    rb"[^\\\r\n\x00]*"
)

UNC_RE = re.compile(
    rb"\\\\[A-Za-z0-9._-]+\\"
    rb"[^\r\n\x00<>:\"|?*]+"
)

UNIX_PATH_RE = re.compile(
    rb"(?:/Users/|/home/|/var/|/tmp/|/Volumes/)"
    rb"[^\s\x00<>\"']+"
)

HOSTNAME_RE = re.compile(
    rb"\b[A-Za-z0-9][A-Za-z0-9_-]{1,62}"
    rb"(?:\.local)?\b",
)

PRIVATE_HOST_HINTS = (
    ".local",
    "desktop-",
    "laptop-",
    "macbook",
    "workstation",
)


def _decode(value: bytes) -> str:
    return value.decode(
        "utf-8",
        errors="replace",
    ).strip()


def _clean_url(value: str) -> str:
    return value.rstrip(
        ".,);]}>\"'"
    )


def _unique(
    values: list[str],
    limit: int = 250,
) -> list[str]:
    output: list[str] = []
    seen: set[str] = set()

    for value in values:
        normalized = value.strip()

        if not normalized:
            continue

        key = normalized.lower()

        if key in seen:
            continue

        seen.add(key)
        output.append(normalized)

        if len(output) >= limit:
            break

    return output


def _ip_details(
    value: str,
) -> dict[str, Any] | None:
    try:
        address = ipaddress.ip_address(
            value
        )
    except ValueError:
        return None

    if address.is_loopback:
        category = "LOOPBACK"
    elif address.is_link_local:
        category = "LINK-LOCAL"
    elif address.is_private:
        category = "PRIVATE"
    elif address.is_multicast:
        category = "MULTICAST"
    elif address.is_reserved:
        category = "RESERVED"
    elif address.is_unspecified:
        category = "UNSPECIFIED"
    elif address.is_global:
        category = "PUBLIC"
    else:
        category = "SPECIAL"

    return {
        "indicator": str(address),
        "version": address.version,
        "category": category,
        "public": bool(
            address.is_global
        ),
        "private": bool(
            address.is_private
        ),
    }


def _extract_ipv6(
    raw_text: str,
) -> list[str]:
    candidates: list[str] = []

    for token in re.split(
        r"[\s<>\[\]{}()\"',;]+",
        raw_text,
    ):
        token = token.strip(
            ".,:;"
        )

        if ":" not in token:
            continue

        try:
            address = ipaddress.ip_address(
                token
            )
        except ValueError:
            continue

        if address.version == 6:
            candidates.append(
                str(address)
            )

    return _unique(candidates)


def _extract_hostnames(
    data: bytes,
) -> list[str]:
    output: list[str] = []

    for match in HOSTNAME_RE.findall(
        data
    ):
        value = _decode(match)
        lowered = value.lower()

        if any(
            hint in lowered
            for hint in PRIVATE_HOST_HINTS
        ):
            output.append(value)

    return _unique(output)


def _domain_from_url(
    url: str,
) -> str | None:
    try:
        parsed = urlparse(url)
    except ValueError:
        return None

    hostname = parsed.hostname

    if not hostname:
        return None

    return hostname.lower()


def _context(
    data: bytes,
    needle: str,
    radius: int = 70,
) -> str | None:
    encoded = needle.encode(
        "utf-8",
        errors="ignore",
    )

    if not encoded:
        return None

    position = data.lower().find(
        encoded.lower()
    )

    if position < 0:
        return None

    start = max(
        0,
        position - radius,
    )

    end = min(
        len(data),
        position
        + len(encoded)
        + radius,
    )

    snippet = data[
        start:end
    ].decode(
        "utf-8",
        errors="replace",
    )

    snippet = re.sub(
        r"\s+",
        " ",
        snippet,
    ).strip()

    return snippet[:300]


def _indicator(
    kind: str,
    value: str,
    source: str,
    category: str | None = None,
    context: str | None = None,
) -> dict[str, Any]:
    return {
        "type": kind,
        "indicator": value,
        "source": source,
        "category": category,
        "context": context,
        "reputation": "NOT CHECKED",
    }


def analyze_threat_intelligence(
    data: bytes,
    analysis: dict[str, Any],
) -> dict[str, Any]:
    raw_text = data.decode(
        "latin-1",
        errors="ignore",
    )

    urls = _unique(
        [
            _clean_url(
                _decode(match)
            )
            for match in URL_RE.findall(
                data
            )
        ]
    )

    emails = _unique(
        [
            _decode(match)
            for match in EMAIL_RE.findall(
                data
            )
        ]
    )

    ipv4_candidates = _unique(
        [
            _decode(match)
            for match in IPV4_RE.findall(
                data
            )
        ]
    )

    ipv6_candidates = (
        _extract_ipv6(
            raw_text
        )
    )

    ips: list[
        dict[str, Any]
    ] = []

    for value in (
        ipv4_candidates
        + ipv6_candidates
    ):
        details = _ip_details(
            value
        )

        if details:
            ips.append(details)

    domain_candidates = _unique(
        [
            _decode(match).lower()
            for match in DOMAIN_RE.findall(
                data
            )
        ]
    )

    url_domains = [
        domain
        for domain in (
            _domain_from_url(url)
            for url in urls
        )
        if domain
    ]

    email_domains = [
        email.rsplit(
            "@",
            1,
        )[1].lower()
        for email in emails
        if "@" in email
    ]

    domains = _unique(
        domain_candidates
        + url_domains
        + email_domains
    )

    windows_paths = _unique(
        [
            _decode(match)
            for match in WINDOWS_PATH_RE.findall(
                data
            )
        ]
    )

    unc_paths = _unique(
        [
            _decode(match)
            for match in UNC_RE.findall(
                data
            )
        ]
    )

    unix_paths = _unique(
        [
            _decode(match)
            for match in UNIX_PATH_RE.findall(
                data
            )
        ]
    )

    hostnames = _extract_hostnames(
        data
    )

    indicators: list[
        dict[str, Any]
    ] = []

    for url in urls:
        indicators.append(
            _indicator(
                "URL",
                url,
                "Raw document bytes",
                context=_context(
                    data,
                    url,
                ),
            )
        )

    for domain in domains:
        indicators.append(
            _indicator(
                "DOMAIN",
                domain,
                "Document content",
                context=_context(
                    data,
                    domain,
                ),
            )
        )

    for item in ips:
        indicators.append(
            _indicator(
                (
                    "IPv4"
                    if item["version"] == 4
                    else "IPv6"
                ),
                item["indicator"],
                "Document content",
                category=item[
                    "category"
                ],
                context=_context(
                    data,
                    item["indicator"],
                ),
            )
        )

    for email in emails:
        indicators.append(
            _indicator(
                "EMAIL",
                email,
                "Document content",
                context=_context(
                    data,
                    email,
                ),
            )
        )

    origin_artifacts = []

    for hostname in hostnames:
        origin_artifacts.append(
            {
                "type": "HOSTNAME",
                "value": hostname,
                "interpretation": (
                    "Possible local system or "
                    "network hostname."
                ),
            }
        )

    for path in windows_paths:
        origin_artifacts.append(
            {
                "type": "WINDOWS PATH",
                "value": path,
                "interpretation": (
                    "Possible local filesystem "
                    "artifact."
                ),
            }
        )

    for path in unix_paths:
        origin_artifacts.append(
            {
                "type": "UNIX PATH",
                "value": path,
                "interpretation": (
                    "Possible local filesystem "
                    "artifact."
                ),
            }
        )

    for path in unc_paths:
        origin_artifacts.append(
            {
                "type": "UNC PATH",
                "value": path,
                "interpretation": (
                    "Possible Windows network "
                    "share artifact."
                ),
            }
        )

    private_ips = [
        item
        for item in ips
        if item["category"]
        in {
            "PRIVATE",
            "LINK-LOCAL",
            "LOOPBACK",
        }
    ]

    public_ips = [
        item
        for item in ips
        if item["category"]
        == "PUBLIC"
    ]

    suspicious_patterns = []

    for url in urls:
        try:
            parsed = urlparse(url)
            hostname = (
                parsed.hostname
                or ""
            )
        except ValueError:
            continue

        if hostname.startswith(
            "xn--"
        ) or ".xn--" in hostname:
            suspicious_patterns.append(
                {
                    "type":
                        "PUNYCODE DOMAIN",
                    "indicator": url,
                    "reason": (
                        "The hostname contains "
                        "Punycode. This can be "
                        "legitimate but warrants "
                        "review for look-alike "
                        "domains."
                    ),
                }
            )

        try:
            address = (
                ipaddress.ip_address(
                    hostname
                )
            )
        except ValueError:
            address = None

        if address:
            suspicious_patterns.append(
                {
                    "type":
                        "IP-LITERAL URL",
                    "indicator": url,
                    "reason": (
                        "The URL uses an IP "
                        "address instead of a "
                        "hostname."
                    ),
                }
            )

        if "@" in parsed.netloc:
            suspicious_patterns.append(
                {
                    "type":
                        "URL USERINFO",
                    "indicator": url,
                    "reason": (
                        "The URL contains userinfo "
                        "before the hostname. This "
                        "can obscure the actual "
                        "destination."
                    ),
                }
            )

    pdf_indicators = (
        analysis.get(
            "indicators"
        )
        or {}
    )

    active_content = []

    for name in (
        "javascript",
        "open_action",
        "additional_actions",
        "launch",
        "embedded_file",
        "submit_form",
        "rich_media",
        "xfa",
    ):
        value = pdf_indicators.get(
            name
        )

        if value:
            active_content.append(
                {
                    "type": name,
                    "value": value,
                }
            )

    summary = {
        "total_indicators":
            len(indicators),
        "urls":
            len(urls),
        "domains":
            len(domains),
        "emails":
            len(emails),
        "ip_addresses":
            len(ips),
        "public_ips":
            len(public_ips),
        "private_ips":
            len(private_ips),
        "hostnames":
            len(hostnames),
        "origin_artifacts":
            len(origin_artifacts),
        "suspicious_patterns":
            len(suspicious_patterns),
        "reputation_checked": False,
    }

    return {
        "summary": summary,
        "indicators": indicators,
        "network": {
            "public_ips":
                public_ips,
            "private_ips":
                private_ips,
            "domains":
                domains,
            "urls":
                urls,
            "emails":
                emails,
            "hostnames":
                hostnames,
        },
        "origin_artifacts":
            origin_artifacts,
        "paths": {
            "windows":
                windows_paths,
            "unix":
                unix_paths,
            "unc":
                unc_paths,
        },
        "suspicious_patterns":
            suspicious_patterns,
        "active_content":
            active_content,
        "reputation": {
            "status": "NOT CHECKED",
            "mode": "LOCAL ONLY",
            "explanation": (
                "V1 does not send document "
                "artifacts to external threat-"
                "intelligence services."
            ),
        },
        "forensic_note": (
            "Network artifacts found inside a "
            "document do not establish the IP "
            "address, hostname, identity, or "
            "physical location of the computer "
            "that created or saved the file."
        ),
    }
