#!/usr/bin/env python3
"""Experiment 05 - Recovering YOUR OWN wallet: one missing BIP39 word.

Scenario (the legitimate core of tools like BTCRecover):
the lab creates its own 12-word mnemonic, derives its first
BIP44 legacy address (m/44'/0'/0'/0/0), then 'damages' the backup
by blanking one word. Recovery then:

  1. tries all 2048 words of the official BIP39 English wordlist
     in the blank position,
  2. keeps only candidates whose BIP39 checksum is valid
     (for a 12-word phrase, ~2048/16 = ~128 survive),
  3. derives the first address of each survivor and compares it
     with the known address of the lab wallet.

Everything is the lab's own wallet, created deterministically from
lab entropy in this script, holding nothing. Wordlist:
data/bip39-english.txt (official BIP39 English list, 2048 words).

Why this works and 'mnemonic lottery' does not: the search space is
2048, not 2^128, because 11 of the 12 words are already known.
"""
import hashlib
import hmac as hmac_mod
import sys
from pathlib import Path

from seed_rescue._secp import N, point_mul, p2pkh_address  # noqa: E402

WORDS = (Path(__file__).resolve().parent / "data"
         / "bip39-english.txt").read_text().split()
WORD_INDEX = {w: i for i, w in enumerate(WORDS)}


def mnemonic_from_entropy(entropy16):
    assert len(entropy16) == 16
    cs_bits = 4
    digest = hashlib.sha256(entropy16).digest()
    bits = int.from_bytes(entropy16, "big")
    cs = digest[0] >> (8 - cs_bits)
    combined = (bits << cs_bits) | cs
    return [WORDS[(combined >> (11 * (11 - i))) & 0x7FF] for i in range(12)]


def mnemonic_valid(words):
    if len(words) != 12:
        return False
    try:
        idx = [WORD_INDEX[w] for w in words]
    except KeyError:
        return False
    combined = 0
    for i in idx:
        combined = (combined << 11) | i
    entropy = (combined >> 4).to_bytes(16, "big")
    cs_expected = hashlib.sha256(entropy).digest()[0] >> 4
    return (combined & 0xF) == cs_expected


SUPPORTED_WORD_COUNTS = (12, 18, 24)


def checksum_bits(word_count):
    """BIP39 checksum length: entropy_bits / 32, where the
    total is word_count * 11 bits split 32:1."""
    return word_count * 11 // 33


def mnemonic_from_entropy_any(entropy):
    """BIP39 phrase for 16/24/32-byte entropy (12/18/24
    words)."""
    if len(entropy) not in (16, 24, 32):
        raise ValueError("entropy must be 16, 24 or 32 bytes")
    cs_bits = len(entropy) * 8 // 32
    cs = hashlib.sha256(entropy).digest()[0] >> (8 - cs_bits)
    combined = (int.from_bytes(entropy, "big") << cs_bits) | cs
    count = (len(entropy) * 8 + cs_bits) // 11
    return [WORDS[(combined >> (11 * (count - 1 - i))) & 0x7FF]
            for i in range(count)]


def mnemonic_valid_any(words):
    """Checksum check for any supported length (12/18/24)."""
    if len(words) not in SUPPORTED_WORD_COUNTS:
        return False
    try:
        combined = 0
        for w in words:
            combined = (combined << 11) | WORD_INDEX[w]
    except KeyError:
        return False
    cs_bits = checksum_bits(len(words))
    entropy_bits = len(words) * 11 - cs_bits
    entropy = (combined >> cs_bits).to_bytes(
        entropy_bits // 8, "big")
    cs_expected = hashlib.sha256(entropy).digest()[0] >> (8 - cs_bits)
    return (combined & ((1 << cs_bits) - 1)) == cs_expected


def seed_from_mnemonic(words, passphrase=""):
    return hashlib.pbkdf2_hmac(
        "sha512", " ".join(words).encode(),
        ("mnemonic" + passphrase).encode(), 2048, dklen=64)


def ckd_priv(k, c, index):
    if index >= 0x80000000:  # hardened
        data = b"\x00" + k.to_bytes(32, "big") + index.to_bytes(4, "big")
    else:
        x, y = point_mul(k)
        pub = (b"\x03" if y & 1 else b"\x02") + x.to_bytes(32, "big")
        data = pub + index.to_bytes(4, "big")
    digest = hmac_mod.new(c, data, hashlib.sha512).digest()
    child = (int.from_bytes(digest[:32], "big") + k) % N
    return child, digest[32:]


def first_bip44_address(words):
    seed = seed_from_mnemonic(words)
    digest = hmac_mod.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    k, c = int.from_bytes(digest[:32], "big"), digest[32:]
    for index in (44 + 0x80000000, 0x80000000, 0x80000000, 0, 0):
        k, c = ckd_priv(k, c, index)
    return p2pkh_address(k)


def main():
    lab_entropy = hashlib.sha256(b"crypto-forensics-lab mnemonic demo").digest()[:16]
    words = mnemonic_from_entropy(lab_entropy)
    target = first_bip44_address(words)
    print(f"Lab mnemonic (synthetic): {' '.join(words)}")
    print(f"Lab first BIP44 address:  {target}")

    missing_pos = 7
    damaged = words.copy()
    damaged[missing_pos] = "?????"
    print(f"\nDamaged backup: {' '.join(damaged)}  (word #{missing_pos + 1} lost)")

    survivors = []
    for cand in WORDS:
        trial = damaged.copy()
        trial[missing_pos] = cand
        if mnemonic_valid(trial):
            survivors.append(cand)
    print(f"\nChecksum filter: 2048 words -> {len(survivors)} valid candidates")

    found = None
    for i, cand in enumerate(survivors, 1):
        trial = damaged.copy()
        trial[missing_pos] = cand
        if first_bip44_address(trial) == target:
            found = cand
            print(f"Address match after {i} derivations: missing word = {cand!r}")
            break
    print(f"Recovery successful: {found == words[missing_pos]}")
    print("\nContrast: with TWO words missing the same method faces")
    print("2048^2 = 4,194,304 raw candidates; with none missing but the")
    print("phrase unknown, 2^128. Recovery is a small-space problem -")
    print("which is exactly why it only works for your own wallet.")


if __name__ == "__main__":
    main()
