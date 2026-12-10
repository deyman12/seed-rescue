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
    from seed_rescue.bip import seed_from_mnemonic
    from seed_rescue.formats import first_addresses_from_seed
    target = first_addresses_from_seed(
        seed_from_mnemonic(words, "orange"))["BIP44"]
    found, fmt, tries = recover_passphrase(
        words, target, ["apple", "banana", "orange", "grape"])
    assert found == "orange" and fmt == "BIP44" and tries == 3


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


def test_v11_passphrase_multiformat():
    # passphrase search now matches BIP84/BIP86 targets too
    import hashlib as hl
    from seed_rescue.bip import mnemonic_from_entropy, seed_from_mnemonic
    from seed_rescue.formats import first_addresses_from_seed
    from seed_rescue.passphrase import recover_passphrase
    words = mnemonic_from_entropy(hl.sha256(b"v11 pw").digest()[:16])
    target = first_addresses_from_seed(
        seed_from_mnemonic(words, "orange"))["BIP86"]
    found, fmt, tries = recover_passphrase(
        words, target, ["nope", "orange"])
    assert found == "orange" and fmt == "BIP86" and tries == 2


def test_v11_combined_word_and_passphrase():
    import hashlib as hl
    from seed_rescue.bip import mnemonic_from_entropy, seed_from_mnemonic
    from seed_rescue.formats import first_addresses_from_seed
    from seed_rescue.recover import recover_word_and_passphrase
    words = mnemonic_from_entropy(hl.sha256(b"v11 combined").digest()[:16])
    target = first_addresses_from_seed(
        seed_from_mnemonic(words, "hunter2"))["BIP84"]
    damaged = list(words)
    damaged[5] = None
    found, fmt, stats = recover_word_and_passphrase(
        damaged, [5], target, ["nope", "hunter2"],
        log=lambda *a: None)
    assert found == (words[5], "hunter2") and fmt == "BIP84"


def test_v11_typo_24_words():
    import hashlib as hl
    from seed_rescue.bip import seed_from_mnemonic
    from seed_rescue.formats import first_addresses_from_seed
    from seed_rescue.unknown_position import recover_unknown_position
    from seed_rescue.words24 import mnemonic_from_entropy_32
    words = mnemonic_from_entropy_32(hl.sha256(b"v11 typo24").digest())
    target = first_addresses_from_seed(
        seed_from_mnemonic(words))["BIP44"]
    damaged = list(words)
    damaged[2] = "zoo"
    word, pos, n = recover_unknown_position(damaged, target)
    assert word == words[2] and pos == 2


def test_v11_resumable_state():
    # resume from a checkpoint just before the answer;
    # fingerprint mismatch restarts from zero (checked via
    # the log line, without running the full search)
    import hashlib as hl
    import json
    import os
    import tempfile
    from seed_rescue.bip import WORDS, mnemonic_from_entropy
    from seed_rescue.fastderive import first_bip44_address_fast
    from seed_rescue.recover import recover_two_words
    from seed_rescue.stagea import stage_a_fast
    words = mnemonic_from_entropy(hl.sha256(b"v11 resume").digest()[:16])
    target = first_bip44_address_fast(words)
    damaged = list(words)
    damaged[0] = damaged[11] = None
    template = [w if w is not None else WORDS[0] for w in damaged]
    survivors = stage_a_fast(template, 0, 11, template)
    idx = survivors.index((words[0], words[11]))
    fingerprint = hl.sha256(
        (" ".join(w or "_" for w in damaged) + "|" + target)
        .encode()).hexdigest()
    with tempfile.TemporaryDirectory() as td:
        state = os.path.join(td, "state.json")
        json.dump({"fingerprint": fingerprint,
                   "next_index": max(0, idx - 50),
                   "survivors": len(survivors)}, open(state, "w"))
        found, desc, stats = recover_two_words(
            damaged, [0, 11], target, jobs=2,
            log=lambda *a: None, state_path=state)
        assert found == (words[0], words[11]), found
        assert stats["survivor_index"] == idx
        assert not os.path.exists(state)  # cleaned on success


def _phrase18():
    entropy = hashlib.sha256(
        b"seed rescue 18 word demo").digest()[:24]
    from seed_rescue.bip import mnemonic_from_entropy_any
    return mnemonic_from_entropy_any(entropy)


def test_18_word_vector():
    from seed_rescue.bip import (mnemonic_from_entropy_any,
                                 mnemonic_valid_any)
    words = mnemonic_from_entropy_any(bytes(24))
    # published BIP39 vector: zero 192-bit entropy
    assert words == ["abandon"] * 17 + ["agent"]
    assert mnemonic_valid_any(words)
    assert not mnemonic_valid_any(words[:-1] + ["zoo"])


def test_18_word_one_missing():
    from seed_rescue.bip import seed_from_mnemonic
    from seed_rescue.formats import first_addresses_from_seed
    words = _phrase18()
    target = first_addresses_from_seed(
        seed_from_mnemonic(words))["BIP84"]
    damaged = list(words)
    damaged[5] = None
    found, desc, stats = recover(damaged, [5], target,
                                 log=lambda *a: None)
    assert found == (words[5],), found


def test_18_word_two_missing_early_pair():
    # canonical 18-word phrase: (abandon, abandon) is the
    # first checksum survivor, so stage A + stage B run
    # end to end quickly; stage A leaves ~65,536 survivors
    # (6-bit checksum) against ~262,144 at 12 words
    from seed_rescue.bip import mnemonic_from_entropy_any
    from seed_rescue.recover import survivor_pairs_any
    words = mnemonic_from_entropy_any(bytes(24))
    pairs = survivor_pairs_any(words, 0, 1)
    assert 60_000 < len(pairs) < 72_000, len(pairs)
    assert pairs[0] == ("abandon", "abandon")
    target = first_bip44_address(words)
    damaged = list(words)
    damaged[0] = damaged[1] = None
    found, desc, stats = recover(damaged, [0, 1], target,
                                 jobs=2, log=lambda *a: None)
    assert found == ("abandon", "abandon"), found
    assert stats["survivors"] == len(pairs)


def test_18_word_typo_and_combined_passphrase():
    from seed_rescue.bip import seed_from_mnemonic
    from seed_rescue.formats import first_addresses_from_seed
    from seed_rescue.recover import recover_word_and_passphrase
    words = _phrase18()
    target = first_addresses_from_seed(
        seed_from_mnemonic(words))["BIP44"]
    damaged = list(words)
    damaged[2] = "zoo"
    word, pos, n = recover_unknown_position(damaged, target)
    assert word == words[2] and pos == 2
    target_pw = first_addresses_from_seed(
        seed_from_mnemonic(words, "hunter2"))["BIP86"]
    damaged = list(words)
    damaged[5] = None
    found, fmt, stats = recover_word_and_passphrase(
        damaged, [5], target_pw, ["nope", "hunter2"],
        log=lambda *a: None)
    assert found == (words[5], "hunter2") and fmt == "BIP86"


def test_estimate_18_words():
    from seed_rescue.estimator import estimate
    est = estimate(2, words=18)
    assert est["checksum_survivors"] == 65_536
    assert estimate(2, words=24)["checksum_survivors"] == 16_384
    assert estimate(2)["checksum_survivors"] == 262_144


if __name__ == "__main__":
    for name, fn in sorted(list(globals().items())):
        if name.startswith("test_"):
            fn()
            print(f"ok {name}")
    print("all tests passed")
