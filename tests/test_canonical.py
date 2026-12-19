import json
import unicodedata

import pytest
import rfc8785
from hypothesis import given, settings
from hypothesis import strategies as st

from actmark.core import CanonicalizationError, canonicalize, parse_strict, ref_of

SAFE = 2**53 - 1
text = st.text(st.characters(exclude_categories=["Cs"]), max_size=20).map(lambda s: unicodedata.normalize("NFC", s))
json_values = st.recursive(
    st.none() | st.booleans() | st.integers(-SAFE, SAFE) | text,
    lambda children: st.lists(children, max_size=4) | st.dictionaries(text, children, max_size=4),
    max_leaves=20,
)


@given(json_values)
@settings(max_examples=400, deadline=None)
def test_matches_the_reference_rfc8785_implementation(value):
    assert canonicalize(value) == rfc8785.dumps(value)


@given(json_values)
@settings(max_examples=200, deadline=None)
def test_roundtrip_is_stable(value):
    once = canonicalize(value)
    assert canonicalize(parse_strict(once)) == once


@given(st.dictionaries(text, st.integers(-5, 5), min_size=2, max_size=6), st.randoms())
@settings(max_examples=100, deadline=None)
def test_key_insertion_order_does_not_matter(d, rnd):
    items = list(d.items())
    rnd.shuffle(items)
    assert ref_of(dict(items)) == ref_of(d)


def test_keys_sort_by_utf16_code_unit_not_code_point():
    # U+1F600 is a surrogate pair starting 0xD83D, which sorts before U+FB01 in UTF-16 but after it by code point.
    out = canonicalize({"ﬁ": 1, "\U0001f600": 2}).decode()
    assert out.index("\U0001f600") < out.index("ﬁ")


@pytest.mark.parametrize("value", [1.5, 0.0, float("nan"), 2**53, -(2**53), "é", "\ud800", {1: "a"}, {"a": {1, 2}}, b"x"])
def test_rejects_values_outside_the_profile(value):
    with pytest.raises(CanonicalizationError):
        canonicalize(value)


@pytest.mark.parametrize("text_", ['{"p": 0.85}', '{"n": 1e3}', '{"n": 1.0}', '{"a": 1, "a": 2}', '{"n": NaN}', '{"a": ', b"\xff"])
def test_strict_parser_rejects(text_):
    with pytest.raises(CanonicalizationError):
        parse_strict(text_)


def test_bool_is_not_confused_with_int():
    assert canonicalize([True, 1, False, 0]) == b"[true,1,false,0]"


def test_deep_nesting_is_refused_not_crashed():
    value = []
    for _ in range(200):
        value = [value]
    with pytest.raises(CanonicalizationError):
        canonicalize(value)
    with pytest.raises(CanonicalizationError):
        parse_strict("[" * 100_000 + "]" * 100_000)
