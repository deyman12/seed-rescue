"""Verification suite for Seed Rescue.

Anchored on published BIP test vectors and on recovery
cases with known answers. Run: python -m pytest tests/
or plain: python tests/test_seed_rescue.py
"""
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from seed_rescue.bip import (  # noqa: E402
    WORDS, first_bip44_address, mnemonic_from_entropy, mnemonic_valid)
from seed_rescue.fastsegwit import bip84_address_fast, bip86_address_fast
from seed_rescue.passphrase import recover_passphrase
from seed_rescue.recover import parse_phrase, recover
from seed_rescue.unknown_position import recover_unknown_position
from seed_rescue.words24 import mnemonic_valid_24

CANON = ("abandon " * 11 + "about").split()


def test_wordlist():
    assert len(WORDS) == 2048 and WORDS[0] == "abandon" \
        and WORDS[-1] == "zoo"


def test_bip44_vector():
    # private key 1 and the canonical mnemonic, documented addresses
    from seed_rescue.crypto import address_of
    assert address_of(1) == "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
    assert first_bip44_address(CANON) == \
        "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA"
    assert mnemonic_valid(CANON)


def test_bip84_bip86_vectors():
    # published BIP84 / BIP86 test vectors for the canonical mnemonic
    assert bip84_address_fast(CANON) == \
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
    assert bip86_address_fast(CANON) == \
        "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"


def _lab_phrase():
    entropy = hashlib.sha256(b"seed-rescue test wallet").digest()[:16]
    return mnemonic_from_entropy(entropy)


def test_recover_one_word():
    words = _lab_phrase()
    target = first_bip44_address(words)
    damaged = list(words)
    damaged[5] = None
    found, desc, stats = recover(damaged, [5], target)
    assert found == (words[5],), (found, words[5])


def test_recover_two_words_early_pair():
    # the canonical phrase starts with (abandon, abandon) =
    # word indices (0, 0), the first checksum survivor in
    # stage A's ordering, so the full stage A + stage B
    # pipeline completes quickly end to end
    target = first_bip44_address(CANON)
    damaged = list(CANON)
    damaged[0] = damaged[1] = None
    found, desc, stats = recover(damaged, [0, 1], target, jobs=2,
                                 log=lambda *a: None)
    assert found == ("abandon", "abandon"), found


def test_passphrase_recovery():
    words = _lab_phrase()
    from seed_rescue.passphrase import _first_address
    target = _first_address(words, "orange")
    found, tries = recover_passphrase(
        words, target, ["apple", "banana", "orange", "grape"])
    assert found == "orange" and tries == 3


def test_typo_recovery():
    words = _lab_phrase()
    target = first_bip44_address(words)
    damaged = list(words)
    damaged[8] = "galaxy" if words[8] != "galaxy" else "zoo"
    found = recover_unknown_position(damaged, target)
    word, pos, n = found
    assert word == words[8] and pos == 8, found


def test_24_word_one_missing():
    import hashlib as hl
    from seed_rescue.words24 import mnemonic_from_entropy_32
    words = mnemonic_from_entropy_32(
        hl.sha256(b"seed-rescue 24").digest())
    assert mnemonic_valid_24(words)
    target = bip84_address_fast(words)
    damaged = list(words)
    damaged[3] = None
    found, desc, stats = recover(damaged, [3], target)
    assert found == (words[3],), found


def test_parse_phrase():
    words, blanks = parse_phrase("alpha bravo _ delta ?")
    assert blanks == [2, 4] and words[2] is None


if __name__ == "__main__":
    for name, fn in sorted(list(globals().items())):
        if name.startswith("test_"):
            fn()
            print(f"ok {name}")
    print("all tests passed")
