from baysoz_ottlproof.config import extract_collector_statements, split_statements


def test_split_basic():
    statements = split_statements('set(a, 1)\nset(b, 2)\n')
    assert [statement.text for statement in statements] == ["set(a, 1)", "set(b, 2)"]
    assert [statement.line for statement in statements] == [1, 2]


def test_split_skips_blank_and_comment_lines():
    statements = split_statements("# comment\n\nset(a, 1)\n   \n# x\nset(b, 2)\n")
    assert [statement.text for statement in statements] == ["set(a, 1)", "set(b, 2)"]
    assert [statement.line for statement in statements] == [3, 6]


def test_split_multiline_statement():
    text = 'set(\n  attributes["x"],\n  "y"\n)\n'
    statements = split_statements(text)
    assert len(statements) == 1
    assert statements[0].line == 1
    assert statements[0].text.startswith("set(")


def test_split_ignores_hash_in_string():
    statements = split_statements('set(attributes["x"], "a # b")\n')
    assert len(statements) == 1
    assert "# b" in statements[0].text


def test_start_line_offset():
    statements = split_statements("set(a, 1)\n", start_line=42)
    assert statements[0].line == 42


def test_extract_collector_statements():
    text = """receivers:
  otlp:
    protocols:
      grpc:
processors:
  transform:
    error_mode: ignore
    log_statements:
      - context: log
        statements:
          - 'set(log.attributes["env"], "prod")'
          - set(log.attributes["team"], "platform")
          - "delete_key(log.attributes, \\"authorization\\")"
  attributes:
    actions:
      - key: foo
        action: delete
exporters:
  debug:
"""
    statements = extract_collector_statements(text)
    assert [statement.text for statement in statements] == [
        'set(log.attributes["env"], "prod")',
        'set(log.attributes["team"], "platform")',
        'delete_key(log.attributes, "authorization")',
    ]
    assert [statement.line for statement in statements] == [11, 12, 13]


def test_extract_no_statements():
    assert extract_collector_statements("processors:\n  batch:\n") == []


def test_extract_skips_block_scalars():
    text = """processors:
  transform:
    statements:
      - >
        set(log.body, "x")
"""
    assert extract_collector_statements(text) == []
