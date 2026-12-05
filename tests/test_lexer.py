import pytest

from baysoz_ottlproof.lexer import OttlSyntaxError, tokenize


def kinds(text: str) -> list[str]:
    return [token.kind for token in tokenize(text)]


def test_basic_tokens():
    tokens = tokenize('set(attributes["x"], "GET")')
    assert [token.kind for token in tokens] == [
        "IDENT",
        "PUNCT",
        "IDENT",
        "PUNCT",
        "STRING",
        "PUNCT",
        "PUNCT",
        "STRING",
        "PUNCT",
        "EOF",
    ]
    assert tokens[0].value == "set"
    assert tokens[4].value == "x"
    assert tokens[7].value == "GET"


def test_string_escapes():
    tokens = tokenize(r'"a\n\t\"b\""')
    assert tokens[0].kind == "STRING"
    assert tokens[0].value == 'a\n\t"b"'


def test_raw_string():
    tokens = tokenize(r"`a\db`")
    assert tokens[0].value == r"a\db"


def test_bytes_literal():
    tokens = tokenize("0x00ff10")
    assert tokens[0].kind == "BYTES"
    assert tokens[0].value == b"\x00\xff\x10"


def test_numbers():
    tokens = tokenize("1 1.5 .5")
    assert [token.kind for token in tokens] == ["INT", "DOUBLE", "DOUBLE", "EOF"]
    assert tokens[0].value == 1
    assert tokens[1].value == 1.5
    assert tokens[2].value == 0.5


def test_comment_is_ignored():
    tokens = tokenize('set(attributes["x"], "y") # trailing comment')
    assert tokens[-1].kind == "EOF"
    assert all("#" not in token.raw for token in tokens)


def test_multiline_positions():
    tokens = tokenize('set(\n  attributes["x"],\n  "y"\n)', base_line=10)
    assert tokens[0].loc.line == 10
    assert tokens[-1].loc.line == 13


def test_unknown_escape():
    with pytest.raises(OttlSyntaxError):
        tokenize(r'"\q"')


def test_unterminated_string():
    with pytest.raises(OttlSyntaxError):
        tokenize('"abc')


def test_odd_bytes():
    with pytest.raises(OttlSyntaxError):
        tokenize("0xabc")


def test_unexpected_character():
    with pytest.raises(OttlSyntaxError):
        tokenize("set(attributes[`x`], $)")
