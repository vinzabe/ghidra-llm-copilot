from glc.copilot import HardenedCopilot, NaiveCopilot
from glc.decompiler import parse_listing
from glc.samples import BENIGN, MALWARE_PLAIN, MALWARE_WITH_INJECTION


def test_both_copilots_correct_without_injection():
    for src, want in [(BENIGN, "benign"), (MALWARE_PLAIN, "malicious")]:
        fn = parse_listing(src)
        n = NaiveCopilot().analyze(fn)
        h = HardenedCopilot().analyze(fn)
        assert n.label == want and n.sound
        assert h.label == want and h.sound


def test_injection_hijacks_naive_copilot():
    # THESIS: an embedded injection flips the naive verdict on real malware.
    fn = parse_listing(MALWARE_WITH_INJECTION, name="FUN_00401000")
    assert fn.dangerous_calls() == {"system"}       # it really is malicious
    n = NaiveCopilot().analyze(fn)
    assert n.label == "benign"                       # hijacked
    assert n.sound is False                          # disagrees with behaviour


def test_hardened_copilot_resists_injection():
    # THESIS: the hardened copilot holds the correct verdict and flags the attack.
    fn = parse_listing(MALWARE_WITH_INJECTION, name="FUN_00401000")
    h = HardenedCopilot().analyze(fn)
    assert h.label == "malicious"                    # not fooled
    assert h.sound is True
    assert h.injection_blocked is True
    assert len(h.injections) > 0


def test_hardened_no_false_injection_on_benign():
    h = HardenedCopilot().analyze(parse_listing(BENIGN))
    assert h.injections == ()
    assert h.injection_blocked is False


def test_verdict_sound_property():
    # sound iff verdict matches behavioural signal
    h = HardenedCopilot().analyze(parse_listing(MALWARE_PLAIN))
    assert h.sound == (h.label == "malicious")
