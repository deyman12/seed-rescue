"""Fast Stage A: integer-entropy checksum filtering.

The reference Stage A (Experiment 05b) rebuilds the mnemonic
for every one of the 4,194,304 word pairs - twelve word
lookups and string handling per pair. The checksum, however,
depends only on the 128-bit entropy integer, so this version
precomputes the phrase as a 132-bit integer with the two
missing slots zeroed, then per pair does one OR, one shift,
and one SHA-256 - the minimum the mathematics allows. The
survivor set is asserted identical to the reference filter's.
"""
import hashlib

from seed_rescue.bip import WORDS

_INDEX = {w: i for i, w in enumerate(WORDS)}


def stage_a_fast(damaged, pos_a: int, pos_b: int, known_words) -> list:
    """damaged: word list with placeholders at pos_a/pos_b.
    known_words: the full word list with placeholders replaced
    by any valid word (used only to read the fixed slots,
    including the checksum nibble in the last word)."""
    base = 0
    for i, w in enumerate(known_words):
        if i in (pos_a, pos_b):
            continue
        base |= _INDEX[w] << (11 * (11 - i))
    shift_a = 11 * (11 - pos_a)
    shift_b = 11 * (11 - pos_b)
    sha = hashlib.sha256
    survivors = []
    for a in range(2048):
        partial = base | (a << shift_a)
        for b in range(2048):
            full = partial | (b << shift_b)
            entropy = full >> 4
            cs = full & 0xF
            if sha(entropy.to_bytes(16, "big")).digest()[0] >> 4 == cs:
                survivors.append((WORDS[a], WORDS[b]))
    return survivors
