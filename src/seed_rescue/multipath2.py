"""Multi-format recovery: BIP44 + BIP84 (SegWit) + BIP86
(Taproot).

Round 20's multi-path search covered legacy BIP44 only, and
Round 21's multi-format extension paid ~45 s per one-word
search because every leaf re-derived its full path. This
version derives all 24 leaves per survivor through
fastsegwit.derive_all_leaves, which shares derivation
prefixes across paths. Measured honestly: the demo improves
only ~45 s -> ~39 s, because prefix sharing removes the
cheap part — per-leaf point multiplications (every leaf's
own CKD step and address encoding) dominate pure-Python
BIP32, and no tree restructuring removes those. Another
implementation-bound result, kept with its numbers.
"""
import hashlib

from seed_rescue.bip import WORDS, mnemonic_from_entropy, mnemonic_valid

from .fastsegwit import derive_all_leaves_batched as derive_all_leaves

SEARCH_ORDER = ([("BIP84", a, 0, i) for a in (0, 1) for i in (0, 1, 2)]
                + [("BIP86", a, 0, i) for a in (0, 1) for i in (0, 1, 2)]
                + [("BIP44", a, c, i) for a in (0, 1) for c in (0, 1)
                   for i in (0, 1, 2)])


def _describe(fmt, a, c, i):
    purpose = {"BIP44": 44, "BIP84": 84, "BIP86": 86}[fmt]
    return f"{fmt} m/{purpose}'/0'/{a}'/{c}/{i}"


def recover_multiformat(damaged, missing_index, target_address):
    """Returns (word, path_description, derivations)."""
    derivations = 0
    for word in WORDS:
        trial = list(damaged)
        trial[missing_index] = word
        if not mnemonic_valid(trial):
            continue
        leaves = derive_all_leaves(trial)
        for key in SEARCH_ORDER:
            derivations += 1
            if leaves[key] == target_address:
                return word, _describe(*key), derivations
    return None, None, derivations


def multiformat_demo() -> dict:
    from .fastsegwit import bip84_address_fast
    words = mnemonic_from_entropy(
        hashlib.sha256(b"crypto-forensics-lab mnemonic demo").digest()[:16])
    target = bip84_address_fast(words, 0, 0, 1)
    damaged = list(words)
    missing = 5
    damaged[missing] = "?????"
    word, path, derivs = recover_multiformat(damaged, missing, target)
    return {"recovered_word": word, "correct": word == words[missing],
            "found_at": path, "derivations": derivs}
