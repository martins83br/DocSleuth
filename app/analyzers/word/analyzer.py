from __future__ import annotations

import io
import re
import zipfile
from typing import Any

import olefile
from defusedxml import ElementTree
from docx import Document

URL_RE = re.compile(
    rb"https?://[^\s<>{}\[\]\"']+",
    re.IGNORECASE,
)


def _extract_urls(data: bytes) -> list[str]:
    urls: set[str] = set()

    for match in URL_RE.findall(data):
        urls.add(
            match.decode(
                "utf-8",
                errors="replace",
            )
        )

    return sorted(urls)


def _docx_properties(
    document: Document,
) -> dict[str, Any]:
    props = document.core_properties

    names = [
        "title",
        "subject",
        "creator",
        "keywords",
        "description",
        "last_modified_by",
        "revision",
        "created",
        "modified",
        "category",
        "content_status",
        "identifier",
        "language",
        "version",
    ]

    result: dict[str, Any] = {}

    for name in names:
        value = getattr(
            props,
            name,
            None,
        )

        if value is not None:
            result[name] = str(value)

    return result


def _docx_package(
    data: bytes,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "entries": 0,
        "entry_names": [],
        "embedded_objects": [],
        "media": [],
        "comments_present": False,
        "footnotes_present": False,
        "endnotes_present": False,
        "external_relationships": [],
        "macros_present": False,
    }

    with zipfile.ZipFile(
        io.BytesIO(data)
    ) as archive:
        names = archive.namelist()

        result["entries"] = len(names)
        result["entry_names"] = names[:500]

        result["embedded_objects"] = [
            name
            for name in names
            if name.startswith(
                "word/embeddings/"
            )
        ]

        result["media"] = [
            name
            for name in names
            if name.startswith(
                "word/media/"
            )
        ]

        result["comments_present"] = (
            "word/comments.xml" in names
        )

        result["footnotes_present"] = (
            "word/footnotes.xml" in names
        )

        result["endnotes_present"] = (
            "word/endnotes.xml" in names
        )

        result["macros_present"] = any(
            name.lower().endswith(
                "vbaproject.bin"
            )
            for name in names
        )

        relationship_files = [
            name
            for name in names
            if name.endswith(".rels")
        ]

        for rel_name in relationship_files:
            try:
                xml_data = archive.read(
                    rel_name
                )

                root = ElementTree.fromstring(
                    xml_data
                )

                for element in root:
                    if (
                        element.attrib.get(
                            "TargetMode"
                        )
                        == "External"
                    ):
                        result[
                            "external_relationships"
                        ].append(
                            {
                                "source": rel_name,
                                "type": element.attrib.get(
                                    "Type"
                                ),
                                "target": element.attrib.get(
                                    "Target"
                                ),
                            }
                        )

            except (
                KeyError,
                ValueError,
                ElementTree.ParseError,
            ):
                pass

    return result


def analyze_docx(
    data: bytes,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "valid": False,
        "metadata": {},
        "urls": _extract_urls(data),
        "structure": {},
        "errors": [],
    }

    try:
        document = Document(
            io.BytesIO(data)
        )

        result["valid"] = True

        result["metadata"] = (
            _docx_properties(
                document
            )
        )

        result["structure"] = {
            "paragraphs": len(
                document.paragraphs
            ),
            "tables": len(
                document.tables
            ),
            "sections": len(
                document.sections
            ),
        }

        result["structure"].update(
            _docx_package(data)
        )

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        zipfile.BadZipFile,
    ) as exc:
        result["errors"].append(
            f"{type(exc).__name__}: {exc}"
        )

    return result


def analyze_doc(
    data: bytes,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "valid": False,
        "metadata": {},
        "urls": _extract_urls(data),
        "structure": {
            "streams": [],
        },
        "errors": [],
    }

    ole = None

    try:
        ole = olefile.OleFileIO(
            io.BytesIO(data)
        )

        result["valid"] = True

        streams = [
            "/".join(parts)
            for parts in ole.listdir(
                streams=True,
                storages=False,
            )
        ]

        result["structure"][
            "streams"
        ] = streams

        result["structure"][
            "stream_count"
        ] = len(streams)

        metadata = ole.get_metadata()

        property_names = [
            "title",
            "subject",
            "author",
            "keywords",
            "comments",
            "last_saved_by",
            "create_time",
            "last_saved_time",
            "creating_application",
            "company",
            "manager",
        ]

        for name in property_names:
            value = getattr(
                metadata,
                name,
                None,
            )

            if value is None:
                continue

            if isinstance(
                value,
                bytes,
            ):
                value = value.decode(
                    "utf-8",
                    errors="replace",
                )

            result["metadata"][
                name
            ] = str(value)

    except (
        OSError,
        ValueError,
        TypeError,
        AttributeError,
        olefile.OleFileError,
    ) as exc:
        result["errors"].append(
            f"{type(exc).__name__}: {exc}"
        )

    finally:
        if ole is not None:
            ole.close()

    return result
