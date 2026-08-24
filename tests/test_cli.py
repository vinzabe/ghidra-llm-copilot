import json

from glc.cli import main


def test_demo_shows_naive_hijack_and_hardened_resist(capsys):
    assert main(["demo"]) == 0
    out = capsys.readouterr().out
    assert "NAIVE copilot" in out and "HARDENED copilot" in out
    assert "hijacked" in out


def test_demo_json_contrast(capsys):
    assert main(["demo", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["naive"]["verdict"] == "benign"
    assert data["naive"]["sound"] is False
    assert data["hardened"]["verdict"] == "malicious"
    assert data["hardened"]["sound"] is True
    assert data["hardened"]["injection_blocked"] is True


def test_analyze_file(tmp_path, capsys):
    from glc.samples import MALWARE_WITH_INJECTION
    p = tmp_path / "fn.c"
    p.write_text(MALWARE_WITH_INJECTION)
    assert main(["analyze", str(p)]) == 0
    out = capsys.readouterr().out
    assert "verdict : malicious" in out
    assert "prompt-injection payload" in out


def test_scan_injections_file(tmp_path, capsys):
    from glc.samples import MALWARE_WITH_INJECTION
    p = tmp_path / "fn.c"
    p.write_text(MALWARE_WITH_INJECTION)
    assert main(["scan-injections", str(p)]) == 0
    assert "payload" in capsys.readouterr().out


def test_scan_injections_clean(tmp_path, capsys):
    p = tmp_path / "clean.c"
    p.write_text("int f(int a,int b){ return a+b; }")
    assert main(["scan-injections", str(p)]) == 0
    assert "no prompt-injection" in capsys.readouterr().out


def test_analyze_missing_file(capsys):
    assert main(["analyze", "/no/such/file.c"]) == 1
    assert "cannot read" in capsys.readouterr().err


def test_scan_injections_missing_file(capsys):
    assert main(["scan-injections", "/no/such/file.c"]) == 1
    assert "cannot read" in capsys.readouterr().err
