from racon.banner import banner_excerpt, clean_banner


def test_clean_banner_normalizes_line_endings_and_controls():
    raw = b"220 hello\r\nline\x00two\r\n"
    assert clean_banner(raw) == "220 hello\nline two"
    assert clean_banner(b"") == ""
    assert clean_banner(b"\xff\xfe") == "\ufffd\ufffd"


def test_banner_excerpt_collapses_whitespace_and_truncates():
    assert banner_excerpt("  a \n b\t c ") == "a b c"
    excerpt = banner_excerpt("x" * 400)
    assert len(excerpt) == 300
    assert excerpt.endswith("...")

