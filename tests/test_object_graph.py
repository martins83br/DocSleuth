from app.services.object_graph import (
    analyze_object_graph,
)


def _investigation(
    objects,
):
    return {
        "objects": objects,
    }


def test_object_graph_builds_references():
    data = (
        b"%PDF-1.7\n"
        b"1 0 obj\n"
        b"<< /Type /Catalog "
        b"/Pages 2 0 R >>\n"
        b"endobj\n"
        b"2 0 obj\n"
        b"<< /Type /Pages >>\n"
        b"endobj\n"
        b"trailer\n"
        b"<< /Root 1 0 R >>\n"
        b"%%EOF\n"
    )

    first = data.find(
        b"1 0 obj"
    )

    second = data.find(
        b"2 0 obj"
    )

    result = analyze_object_graph(
        data,
        _investigation(
            [
                {
                    "object": 1,
                    "generation": 0,
                    "offset": first,
                    "length":
                        second - first,
                    "type": "Catalog",
                    "subtype": None,
                    "has_stream": False,
                    "has_javascript":
                        False,
                    "has_uri": False,
                    "has_signature":
                        False,
                    "preview":
                        "Catalog",
                },
                {
                    "object": 2,
                    "generation": 0,
                    "offset": second,
                    "length":
                        len(data)
                        - second,
                    "type": "Pages",
                    "subtype": None,
                    "has_stream": False,
                    "has_javascript":
                        False,
                    "has_uri": False,
                    "has_signature":
                        False,
                    "preview":
                        "Pages",
                },
            ]
        ),
    )

    assert (
        result["summary"][
            "objects"
        ]
        == 2
    )

    assert (
        result["summary"][
            "references"
        ]
        >= 1
    )

    assert "1 0" in result[
        "roots"
    ]

    assert (
        result["summary"][
            "reachable_objects"
        ]
        == 2
    )


def test_object_graph_detects_dangling_reference():
    data = (
        b"%PDF-1.7\n"
        b"1 0 obj\n"
        b"<< /Type /Catalog "
        b"/Pages 99 0 R >>\n"
        b"endobj\n"
        b"trailer\n"
        b"<< /Root 1 0 R >>\n"
        b"%%EOF\n"
    )

    offset = data.find(
        b"1 0 obj"
    )

    result = analyze_object_graph(
        data,
        _investigation(
            [
                {
                    "object": 1,
                    "generation": 0,
                    "offset": offset,
                    "length":
                        len(data)
                        - offset,
                    "type": "Catalog",
                    "subtype": None,
                    "has_stream": False,
                    "has_javascript":
                        False,
                    "has_uri": False,
                    "has_signature":
                        False,
                    "preview":
                        "Catalog",
                },
            ]
        ),
    )

    assert (
        result["summary"][
            "dangling_references"
        ]
        >= 1
    )


def test_object_graph_flags_javascript():
    data = (
        b"%PDF-1.7\n"
        b"1 0 obj\n"
        b"<< /Type /Catalog "
        b"/OpenAction 2 0 R >>\n"
        b"endobj\n"
        b"2 0 obj\n"
        b"<< /S /JavaScript "
        b"/JS (app.alert('x')) >>\n"
        b"endobj\n"
        b"trailer\n"
        b"<< /Root 1 0 R >>\n"
        b"%%EOF\n"
    )

    first = data.find(
        b"1 0 obj"
    )

    second = data.find(
        b"2 0 obj"
    )

    result = analyze_object_graph(
        data,
        _investigation(
            [
                {
                    "object": 1,
                    "generation": 0,
                    "offset": first,
                    "length":
                        second - first,
                    "type": "Catalog",
                    "subtype": None,
                    "has_stream": False,
                    "has_javascript":
                        False,
                    "has_uri": False,
                    "has_signature":
                        False,
                    "preview":
                        "Catalog",
                },
                {
                    "object": 2,
                    "generation": 0,
                    "offset": second,
                    "length":
                        len(data)
                        - second,
                    "type": "Unknown",
                    "subtype": None,
                    "has_stream": False,
                    "has_javascript":
                        True,
                    "has_uri": False,
                    "has_signature":
                        False,
                    "preview":
                        "JavaScript",
                },
            ]
        ),
    )

    assert (
        result["summary"][
            "risk_objects"
        ]
        >= 1
    )

    assert any(
        "JavaScript"
        in node["flags"]
        for node in result[
            "nodes"
        ]
    )
