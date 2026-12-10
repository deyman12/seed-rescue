"""BIP39 passphrase (the '25th word') recovery for the owner.

A BIP39 passphrase changes the seed entirely: the same 12
words with a different passphrase are a different wallet.
Owners forget passphrases more often than words. This
module tries a candidate list against a known target
address from the owner's records — the passphrase analogue
of the one-word search, with PBKDF2 as the per-candidate
cost.
"""
import hashlib

from seed_rescue.bip import seed_from_mnemonic
from seed_rescue.formats import first_addresses_from_seed

CANDIDATES = [
    "password", "bitcoin", "satoshi", "crypto", "wallet",
    "orange", "purple", "monkey", "dragon", "shadow",
    "hunter2", "correct horse", "battery staple", "moon",
    "hodl", "diamond", "secret", "private", "backup", "vault",
]


def recover_passphrase(words, target_address, candidates=CANDIDATES):
    """Tries each candidate in all three formats (BIP44,
    BIP84, BIP86 first addresses). Returns
    (passphrase, format, tries) or (None, None, tries)."""
    for i, cand in enumerate(candidates, 1):
        addrs = first_addresses_from_seed(
            seed_from_mnemonic(words, cand))
        for fmt, addr in addrs.items():
            if addr == target_address:
                return cand, fmt, i
    return None, None, len(candidates)


def passphrase_demo() -> dict:
    from seed_rescue.bip import mnemonic_from_entropy
    words = mnemonic_from_entropy(
        hashlib.sha256(b"crypto-forensics-lab mnemonic demo").digest()[:16])
    target = first_addresses_from_seed(
        seed_from_mnemonic(words, "orange"))["BIP84"]
    found, fmt, tries = recover_passphrase(words, target)
    return {"recovered": found, "correct": found == "orange",
            "format": fmt, "tries": tries,
            "candidates": len(CANDIDATES)}
