from __future__ import annotations

import io
import re
from typing import Any

import pymupdf
from PIL import ExifTags, Image

EMAIL_RE = re.compile(
    rb"""
    [A-Z0-9._%+\-]+
    @
    [A-Z0-9.\-]+
    \.[A-Z]{2,}
    """,
    re.IGNORECASE | re.VERBOSE,
)

WINDOWS_PATH_RE = re.compile(
    rb"""
    [A-Za-z]:
    \\
    (?:[^\\\x00\r\n]+\\)*
    [^\\\x00\r\n]+
    """,
    re.VERBOSE,
)

UNIX_PATH_RE = re.compile(
    rb"""
    (?<![A-Za-z0-9])
    /
    (?:
        Users|
        home|
        tmp|
        var|
        private|
        Documents|
        Desktop|
        Downloads
    )
    /
    [^\x00\r\n<>"']+
    """,
    re.VERBOSE,
)

GPS_TAG_IDS = {
    tag_id
    for tag_id, name
    in ExifTags.TAGS.items()
    if name == "GPSInfo"
}


def _unique(
    values: list[str],
    limit: int = 100,
) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()

    for value in values:
        cleaned = value.strip()

        if not cleaned:
            continue

        if cleaned in seen:
            continue

        seen.add(cleaned)
        result.append(cleaned)

        if len(result) >= limit:
            break

    return result


def _decode_matches(
    matches: list[bytes],
) -> list[str]:
    values: list[str] = []

    for item in matches:
        try:
            values.append(
                item.decode(
                    "utf-8",
                    errors="replace",
                )
            )
        except Exception:  # noqa: S112
            continue

    return _unique(values)


def _status(
    inspected: bool,
    count: int,
) -> str:
    if not inspected:
        return "NOT INSPECTED"

    if count:
        return "FOUND"

    return "NOT FOUND"


def _gps_decimal(
    coordinate: Any,
    reference: str | None,
) -> float | None:
    try:
        degrees = float(coordinate[0])
        minutes = float(coordinate[1])
        seconds = float(coordinate[2])

        value = (
            degrees
            + minutes / 60.0
            + seconds / 3600.0
        )

        if reference in {"S", "W"}:
            value *= -1

        return round(value, 7)

    except (
        TypeError,
        ValueError,
        IndexError,
        ZeroDivisionError,
    ):
        return None


def _extract_exif_from_image(
    image_bytes: bytes,
    xref: int,
    extension: str | None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "xref": xref,
        "extension": extension,
        "exif_present": False,
        "tags": {},
        "gps": None,
    }

    try:
        with Image.open(
            io.BytesIO(image_bytes)
        ) as image:
            exif = image.getexif()

            if not exif:
                return result

            result["exif_present"] = True

            tags: dict[str, Any] = {}

            for tag_id, value in exif.items():
                name = ExifTags.TAGS.get(
                    tag_id,
                    str(tag_id),
                )

                if name == "GPSInfo":
                    continue

                if isinstance(
                    value,
                    (str, int, float),
                ):
                    tags[name] = value

            result["tags"] = tags

            gps_ifd = None

            for gps_tag_id in GPS_TAG_IDS:
                try:
                    gps_ifd = exif.get_ifd(
                        gps_tag_id
                    )
                except (
                    KeyError,
                    TypeError,
                    ValueError,
                    AttributeError,
                ):
                    gps_ifd = None

                if gps_ifd:
                    break

            if gps_ifd:
                gps_named = {
                    ExifTags.GPSTAGS.get(
                        key,
                        str(key),
                    ): value
                    for key, value
                    in gps_ifd.items()
                }

                latitude = _gps_decimal(
                    gps_named.get(
                        "GPSLatitude"
                    ),
                    gps_named.get(
                        "GPSLatitudeRef"
                    ),
                )

                longitude = _gps_decimal(
                    gps_named.get(
                        "GPSLongitude"
                    ),
                    gps_named.get(
                        "GPSLongitudeRef"
                    ),
                )

                result["gps"] = {
                    "latitude": latitude,
                    "longitude": longitude,
                    "raw": {
                        key: str(value)
                        for key, value
                        in gps_named.items()
                    },
                }

    except (
        OSError,
        ValueError,
        TypeError,
    ):
        pass

    return result


def _inspect_pdf_images(
    data: bytes,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "status": "NOT INSPECTED",
        "images_found": 0,
        "images_inspected": 0,
        "images_with_exif": 0,
        "gps_records": [],
        "image_metadata": [],
        "errors": [],
    }

    document = None

    try:
        document = pymupdf.open(
            stream=data,
            filetype="pdf",
        )

        result["status"] = "INSPECTED"

        xrefs: set[int] = set()

        for page in document:
            for image in page.get_images(
                full=True
            ):
                if image:
                    xrefs.add(int(image[0]))

        result["images_found"] = len(
            xrefs
        )

        for xref in sorted(xrefs):
            try:
                extracted = (
                    document.extract_image(
                        xref
                    )
                )

                image_bytes = extracted.get(
                    "image"
                )

                if not image_bytes:
                    continue

                result[
                    "images_inspected"
                ] += 1

                metadata = (
                    _extract_exif_from_image(
                        image_bytes,
                        xref,
                        extracted.get("ext"),
                    )
                )

                if metadata[
                    "exif_present"
                ]:
                    result[
                        "images_with_exif"
                    ] += 1

                if metadata.get("gps"):
                    result[
                        "gps_records"
                    ].append(
                        {
                            "xref": xref,
                            **metadata["gps"],
                        }
                    )

                if (
                    metadata["exif_present"]
                    or metadata.get("gps")
                ):
                    result[
                        "image_metadata"
                    ].append(
                        metadata
                    )

            except (
                RuntimeError,
                ValueError,
                TypeError,
                OSError,
            ) as exc:
                result["errors"].append(
                    {
                        "xref": xref,
                        "error": (
                            exc.__class__.__name__
                        ),
                    }
                )

    except (
        RuntimeError,
        ValueError,
        TypeError,
    ) as exc:
        result["errors"].append(
            {
                "error": (
                    exc.__class__.__name__
                )
            }
        )

    finally:
        if document is not None:
            document.close()

    return result


def analyze_deep_metadata(
    data: bytes,
    analysis: dict[str, Any],
    detected_type: str | None,
) -> dict[str, Any]:
    standard = (
        analysis.get("metadata") or {}
    )

    raw = (
        analysis.get("raw_metadata") or {}
    )

    xmp = analysis.get("xmp")

    emails = _decode_matches(
        EMAIL_RE.findall(data)
    )

    windows_paths = _decode_matches(
        WINDOWS_PATH_RE.findall(data)
    )

    unix_paths = _decode_matches(
        UNIX_PATH_RE.findall(data)
    )

    paths = _unique(
        windows_paths + unix_paths
    )

    image_analysis: dict[str, Any] = {
        "status": "NOT INSPECTED",
        "images_found": 0,
        "images_inspected": 0,
        "images_with_exif": 0,
        "gps_records": [],
        "image_metadata": [],
        "errors": [],
    }

    if detected_type == "pdf":
        image_analysis = (
            _inspect_pdf_images(data)
        )

    gps_records = (
        image_analysis.get(
            "gps_records"
        ) or []
    )

    xmp_present = bool(xmp)

    metadata_sources = {
        "pdf_info_dictionary": {
            "status": (
                "FOUND"
                if standard or raw
                else "NOT FOUND"
            ),
            "field_count": (
                len(standard)
                + len(raw)
            ),
        },
        "xmp": {
            "status": (
                "FOUND"
                if xmp_present
                else "NOT FOUND"
            ),
        },
        "embedded_image_exif": {
            "status": _status(
                image_analysis.get(
                    "status"
                ) == "INSPECTED",
                int(
                    image_analysis.get(
                        "images_with_exif",
                        0,
                    )
                ),
            ),
        },
        "embedded_image_gps": {
            "status": _status(
                image_analysis.get(
                    "status"
                ) == "INSPECTED",
                len(gps_records),
            ),
        },
    }

    privacy = {
        "email_addresses": {
            "status": _status(
                True,
                len(emails),
            ),
            "count": len(emails),
            "values": emails,
        },
        "local_file_paths": {
            "status": _status(
                True,
                len(paths),
            ),
            "count": len(paths),
            "values": paths,
        },
        "gps_coordinates": {
            "status": _status(
                image_analysis.get(
                    "status"
                ) == "INSPECTED",
                len(gps_records),
            ),
            "count": len(gps_records),
            "values": gps_records,
        },
    }

    return {
        "sources": metadata_sources,
        "privacy": privacy,
        "embedded_images": (
            image_analysis
        ),
        "coverage": {
            "document_metadata": (
                "INSPECTED"
            ),
            "xmp": "INSPECTED",
            "raw_privacy_strings": (
                "INSPECTED"
            ),
            "embedded_image_metadata": (
                image_analysis.get(
                    "status",
                    "NOT INSPECTED",
                )
            ),
        },
    }
