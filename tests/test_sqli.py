# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
from conftest import build_parts, hits


def test_union_select_in_query(detector):
    assert "sqli-union-select" in hits(detector, build_parts(path="/search", query="q=1%20UNION%20SELECT%20user,pass%20FROM%20accounts"))


def test_union_select_in_body(detector):
    assert "sqli-union-select" in hits(detector, build_parts(path="/login", method="POST", body="user=admin&pass=x' UNION ALL SELECT 1,2--"))


def test_union_select_in_cookie(detector):
    assert "sqli-union-select" in hits(detector, build_parts(path="/", cookie="session=1 union select 1"))


def test_boolean_quote_bypass(detector):
    assert "sqli-boolean-quote" in hits(detector, build_parts(path="/login", query="user=admin'%20OR%20'1'='1"))


def test_numeric_tautology(detector):
    assert "sqli-or-numeric" in hits(detector, build_parts(path="/item", query="id=5%20OR%201=1"))


def test_stacked_statement(detector):
    assert "sqli-stacked-statement" in hits(detector, build_parts(path="/item", query="id=1;DROP%20TABLE%20users"))


def test_comment_terminator(detector):
    assert "sqli-comment-terminator" in hits(detector, build_parts(path="/login", query="user=admin'--"))


def test_time_based_function(detector):
    assert "sqli-time-based" in hits(detector, build_parts(path="/item", query="id=1%20AND%20SLEEP(5)"))


def test_metadata_probe(detector):
    assert "sqli-metadata-probe" in hits(detector, build_parts(path="/item", query="id=1%20UNION%20SELECT%20table_name%20FROM%20information_schema.tables"))


def test_error_extraction_function(detector):
    assert "sqli-error-extraction" in hits(detector, build_parts(path="/item", query="id=1%20AND%20extractvalue(1,concat(0x7e,version()))"))


def test_hex_encoded_statement(detector):
    assert "sqli-hex-encoded" in hits(detector, build_parts(path="/item", query="id=1%20AND%200x4142434445464748"))


def test_sqli_not_flagged_on_apostrophe_in_search(detector):
    assert hits(detector, build_parts(path="/search", query="q=O'Brien%20and%20sons")) == set()


def test_sqli_not_flagged_on_word_union(detector):
    assert hits(detector, build_parts(path="/blog", query="q=union%20station%20news")) == set()


def test_sqli_not_flagged_on_plain_numbers(detector):
    assert hits(detector, build_parts(path="/item", query="id=42&page=2")) == set()
