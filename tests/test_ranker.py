from copilot.ranker import FunctionRecord, score_function, rank_functions


def _rec(**overrides):
    base = dict(addr="0x401000", name="f", size=64, signature="void f(void)",
                num_basic_blocks=4, has_syscall=False,
                has_dangerous_call=False, has_format_string=False,
                callees=[], strings=[], decomp="")
    base.update(overrides)
    return FunctionRecord(**base)


def test_dangerous_call_outscores_safe():
    a = score_function(_rec(name="a", has_dangerous_call=True,
                             decomp="strcpy(buf, src);"))
    b = score_function(_rec(name="b", decomp="return a + b;"))
    assert a.score > b.score


def test_format_string_scored():
    rec = score_function(_rec(name="log", has_format_string=True,
                               decomp="printf(user);"))
    assert "format_string" in rec.score_breakdown


def test_libc_helper_penalised():
    rec = score_function(_rec(name="_init", size=8))
    assert "libc_helper" in rec.score_breakdown
    assert rec.score == 0.0  # clipped


def test_tiny_penalised():
    rec = score_function(_rec(name="x", size=4))
    assert "tiny" in rec.score_breakdown


def test_input_keyword_detected():
    rec = score_function(_rec(name="parse_pkt",
                               decomp="recv(s, buf, 1024); parse_packet();"))
    assert "input_keyword" in rec.score_breakdown


def test_crypto_keyword_detected():
    rec = score_function(_rec(name="check",
                               decomp="md5_init(); aes_encrypt(buf);"))
    assert "crypto_keyword" in rec.score_breakdown


def test_user_string_detected():
    rec = score_function(_rec(name="auth",
                               strings=["/etc/passwd", "fail"]))
    assert "user_string" in rec.score_breakdown


def test_loop_detected():
    rec = score_function(_rec(name="loop",
                               decomp="while (n > 0) { n--; }"))
    assert "loop" in rec.score_breakdown


def test_rank_orders_correctly():
    raw = [
        {"addr": "1", "name": "_init", "size": 8},
        {"addr": "2", "name": "vuln", "size": 64,
         "has_dangerous_call": True, "callees": ["strcpy"],
         "decomp": "char b[8]; strcpy(b, x);"},
        {"addr": "3", "name": "ok", "size": 64,
         "decomp": "return a + b;"},
    ]
    ranked = rank_functions(raw)
    assert ranked[0].name == "vuln"
    assert ranked[-1].name == "_init"


def test_pointer_arith_detected():
    rec = score_function(_rec(name="x",
                               decomp="*p+1 = q[i+4];"))
    assert "pointer_arith" in rec.score_breakdown
