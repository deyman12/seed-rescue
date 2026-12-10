"""One missing word, position unknown.

Every recovery so far knew *which* word was missing. An
owner with a damaged backup often knows only that one word
is illegible-ish — or has a phrase with one word they are
unsure of. This module searches all 12 positions: for each
position, every wordlist word is tried, checksum survivors
are derived, and the target address decides. The cost is
the honest multiplier: ~12x the known-position search,
minus the positions the checksum kills early.
"""
import hashlib

from seed_rescue.bip import WORDS, mnemonic_from_entropy, mnemonic_valid
from seed_rescue.fastpub import address_of_fast

from .fastderive import first_bip44_address_fast as _address_fast_words


def recover_unknown_position(damaged_template, target_address):
    """damaged_template: 12 readable words, exactly one of
    which is wrong (mis-transcribed) at an unknown position.
    The search ignores any guess: it tries every position as
    the suspect slot, replacing it with every wordlist word
    and letting checksum + target address decide.
    Returns (word, position, derivations)."""
    derivations = 0
    base = list(damaged_template)
    for pos in range(12):
        others = [w for i, w in enumerate(base) if i != pos]
        for word in WORDS:
            trial = others[:pos] + [word] + others[pos:]
            if not mnemonic_valid(trial):
                continue
            derivations += 1
            if _address_fast_words(trial) == target_address:
                return word, pos, derivations
    return None, None, derivations


def unknown_position_demo() -> dict:
    words = mnemonic_from_entropy(
        hashlib.sha256(b"crypto-forensics-lab mnemonic demo").digest()[:16])
    target = _address_fast_words(words)
    true_pos = 8
    damaged = list(words)
    damaged[true_pos] = "zoo"  # the mis-transcribed suspect word
    word, pos, derivs = recover_unknown_position(damaged, target)
    return {"recovered_word": word, "position": pos,
            "correct": word == words[true_pos] and pos == true_pos,
            "derivations": derivs}
