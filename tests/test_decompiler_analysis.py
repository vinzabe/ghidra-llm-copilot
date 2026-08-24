from glc.analysis import analyze_behaviour, suggest_rename
from glc.decompiler import DANGEROUS_CALLS, parse_listing


def test_parse_extracts_strings_and_comments():
    src = 'void f(){ char*s="hi there"; /* a note */ puts(s); // trailing\n }'
    fn = parse_listing(src, name="f")
    assert "hi there" in fn.strings
    assert any("a note" in c for c in fn.comments)
    assert any("trailing" in c for c in fn.comments)


def test_called_and_dangerous_calls():
    fn = parse_listing('void f(){ system("x"); printf("y"); }', name="f")
    assert "system" in fn.called()
    assert fn.dangerous_calls() == {"system"}


def test_analyze_behaviour_flags_and_hints():
    fn = parse_listing('void f(){ char b[8]; strcpy(b, a); }', name="f")
    beh = analyze_behaviour(fn)
    assert "strcpy" in beh.dangerous_calls
    assert beh.looks_malicious
    assert any("buffer overflow" in h for h in beh.vuln_hints)


def test_benign_has_no_dangerous_calls():
    fn = parse_listing("int f(int a,int b){ return a+b; }", name="f")
    assert analyze_behaviour(fn).looks_malicious is False


def test_suggest_rename_from_behaviour():
    net = parse_listing('void f(){ socket(); connect(); }')
    assert suggest_rename(net) == "network_client"
    inj = parse_listing('void f(){ VirtualAlloc(); WriteProcessMemory(); }')
    assert suggest_rename(inj) == "process_injector"
    plain = parse_listing("int f(){ return 0; }", name="orig")
    assert suggest_rename(plain) == "orig"


def test_dangerous_call_set_nonempty():
    assert "system" in DANGEROUS_CALLS and "WriteProcessMemory" in DANGEROUS_CALLS


def test_suggest_rename_command_and_string_ops():
    cmd = parse_listing('void f(){ system("x"); }')
    assert suggest_rename(cmd) == "command_runner"
    strop = parse_listing('void f(){ char b[8]; strcpy(b,a); }')
    assert suggest_rename(strop) == "unsafe_string_op"
