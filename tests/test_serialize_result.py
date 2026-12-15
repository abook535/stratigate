"""serialize_result must expose JSON carried in text blocks as data.

Regression: an upstream toolserver returns fetch_page's JSON as a single text
block with no structured_content. It was stored as a string, so the
propose_nodes_edges inject_args rule (path "page_key") never resolved and
every graph write was refused with INJECTION_UNRESOLVED.
"""

from types import SimpleNamespace

from mcp.types import CallToolResult, TextContent

from mcpresult import serialize_result


def _text_result(*texts: str) -> CallToolResult:
    return CallToolResult(content=[TextContent(type="text", text=t) for t in texts])


def test_json_object_text_block_is_parsed():
    out = serialize_result(_text_result(
        '{"page_key":"e15f5fbf71dd3d790632b91e","text_content":"..."}'))
    assert out == {"page_key": "e15f5fbf71dd3d790632b91e", "text_content": "..."}
    assert out["page_key"] == "e15f5fbf71dd3d790632b91e"


def test_json_array_text_block_is_parsed():
    out = serialize_result(_text_result('[{"id": 1}, {"id": 2}]'))
    assert [row["id"] for row in out] == [1, 2]


def test_plain_text_stays_a_string():
    assert serialize_result(_text_result("Pong!")) == "Pong!"


def test_text_that_only_looks_like_json_stays_a_string():
    assert serialize_result(_text_result("{not json")) == "{not json"


def test_structured_content_still_wins_over_text():
    result = SimpleNamespace(data=None, structured_content={"page_key": "s"},
                             content=[TextContent(type="text", text='{"page_key":"t"}')])
    assert serialize_result(result) == {"page_key": "s"}
