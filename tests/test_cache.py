import os
import tempfile

from copilot.cache import AnalysisCache


def test_make_key_deterministic():
    k1 = AnalysisCache.make_key("decomp", "0x401", "m", 1)
    k2 = AnalysisCache.make_key("decomp", "0x401", "m", 1)
    assert k1 == k2


def test_make_key_differs_on_change():
    a = AnalysisCache.make_key("a", "0x401", "m", 1)
    b = AnalysisCache.make_key("b", "0x401", "m", 1)
    c = AnalysisCache.make_key("a", "0x402", "m", 1)
    d = AnalysisCache.make_key("a", "0x401", "n", 1)
    e = AnalysisCache.make_key("a", "0x401", "m", 2)
    assert len({a, b, c, d, e}) == 5


def test_cache_put_get(tmp_path):
    p = str(tmp_path / "c.sqlite")
    c = AnalysisCache(p)
    k = AnalysisCache.make_key("decomp", "0x401", "m", 1)
    c.put(k, binary_path="/tmp/x", addr="0x401", model="m",
          prompt_version=1, payload={"summary": "hi", "tags": ["a"]})
    got = c.get(k)
    assert got["summary"] == "hi"
    assert got["tags"] == ["a"]
    assert c.stats()["entries"] == 1


def test_cache_persists(tmp_path):
    p = str(tmp_path / "c.sqlite")
    c1 = AnalysisCache(p)
    k = AnalysisCache.make_key("d", "1", "m", 1)
    c1.put(k, binary_path="b", addr="1", model="m", prompt_version=1,
           payload={"summary": "x"})
    c1.close()
    c2 = AnalysisCache(p)
    assert c2.get(k)["summary"] == "x"


def test_cache_miss_returns_none(tmp_path):
    c = AnalysisCache(str(tmp_path / "c.sqlite"))
    assert c.get("nope") is None
