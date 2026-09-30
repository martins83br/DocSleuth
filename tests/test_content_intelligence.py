from app.services.content_intelligence import (
    analyze_content_intelligence,
)


def test_empty_data_is_safe():
    result = analyze_content_intelligence(b"")

    assert "classification" in result
    assert "interactive_content" in result
    assert "hidden_content_indicators" in result


def test_active_content_markers():
    data = (
        b"%PDF-1.7\n"
        b"1 0 obj\n"
        b"<< /OpenAction 2 0 R "
        b"/JavaScript 3 0 R >>\n"
        b"endobj\n"
        b"%%EOF\n"
    )

    result = analyze_content_intelligence(data)

    active = result["interactive_content"]

    assert active["javascript_markers"] >= 1
    assert active["open_action_markers"] >= 1
    assert (
        result["active_content_indicator_count"]
        >= 2
    )


def test_hidden_content_markers():
    data = (
        b"%PDF-1.7\n"
        b"/OCProperties << >>\n"
        b"/OCG\n"
        b"3 Tr\n"
        b"%%EOF\n"
    )

    result = analyze_content_intelligence(data)

    assert (
        result[
            "hidden_content_indicator_count"
        ]
        >= 1
    )
