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

from seed_rescue.fastpub import address_of_fast

from .fastderive import HARDENED, _ckd_fast

CANDIDATES = [
    "password", "bitcoin", "satoshi", "crypto", "wallet",
    "orange", "purple", "monkey", "dragon", "shadow",
    "hunter2", "correct horse", "battery staple", "moon",
    "hodl", "diamond", "secret", "private", "backup", "vault",
]


def _seed_with_passphrase(words, passphrase: str) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha512", " ".join(words).encode(),
        ("mnemonic" + passphrase).encode(), 2048, dklen=64)


def _first_address(words, passphrase: str) -> str:
    import hmac as _hmac
    seed = _seed_with_passphrase(words, passphrase)
    digest = _hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    k, c = int.from_bytes(digest[:32], "big"), digest[32:]
    for idx in (44 + HARDENED, HARDENED, HARDENED, 0, 0):
        k, c = _ckd_fast(k, c, idx)
    return address_of_fast(k)


def recover_passphrase(words, target_address, candidates=CANDIDATES):
    """Returns (passphrase, tries) or (None, tries)."""
    for i, cand in enumerate(candidates, 1):
        if _first_address(words, cand) == target_address:
            return cand, i
    return None, len(candidates)


def passphrase_demo() -> dict:
    from seed_rescue.bip import mnemonic_from_entropy
    words = mnemonic_from_entropy(
        hashlib.sha256(b"crypto-forensics-lab mnemonic demo").digest()[:16])
    target = _first_address(words, "orange")
    found, tries = recover_passphrase(words, target)
    return {"recovered": found, "correct": found == "orange",
            "tries": tries, "candidates": len(CANDIDATES)}
