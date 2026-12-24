from scanner.reporting.terminal import safe


def test_safe_strips_control_chars():
    assert "\x1b" not in safe("a\x1b[31mb")


def test_safe_neutralizes_rtlo():
    assert "\u202e" not in safe("invoice\u202efdp.exe")


def test_safe_keeps_normal_unicode():
    assert safe("rapport_été.pdf") == "rapport_été.pdf"
