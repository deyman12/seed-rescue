"""24-word mnemonics: the other standard length.

Everything in this workbench assumed 12 words. A 24-word
phrase carries 256 bits of entropy and an 8-bit checksum,
which changes the recovery arithmetic in the owner's
favour at Stage A: two missing words produce *fewer*
checksum survivors (~2^14) than the 12-word case (~2^18),
because the checksum filters four more bits. Stage B per
survivor is unchanged, so a full two-word recovery on a
24-word phrase is the cheaper of the two.
"""
import hashlib

from seed_rescue.bip import WORDS
from seed_rescue.fastpub import address_of_fast


def mnemonic_valid_24(words) -> bool:
    """Checksum check for the 24-word form (the shared
    helper assumes the 12-word checksum length)."""
    if len(words) != 24:
        return False
    try:
        bits = 0
        for w in words:
            bits = bits << 11 | WORDS.index(w)
    except ValueError:
        return False
    entropy = (bits >> 8).to_bytes(32, "big")
    return hashlib.sha256(entropy).digest()[0] == bits & 0xFF

from .fastderive import first_bip44_address_fast


def mnemonic_from_entropy_32(entropy32: bytes) -> list:
    """BIP39 for 256-bit entropy (the shared helper only
    accepts the 16-byte / 12-word form): 264 bits = entropy
    plus the first 8 bits of its SHA-256, split into 24
    11-bit word indices."""
    assert len(entropy32) == 32
    check = hashlib.sha256(entropy32).digest()[0]
    bits = int.from_bytes(entropy32, "big") << 8 | check
    return [WORDS[(bits >> (11 * (23 - i))) & 0x7FF] for i in range(24)]


def make_24() -> list:
    entropy = hashlib.sha256(
        b"crypto-forensics-lab 24-word demo").digest()
    return mnemonic_from_entropy_32(entropy)


def recover_one_word_24(damaged, missing_index, target_address):
    derivations = 0
    for word in WORDS:
        trial = list(damaged)
        trial[missing_index] = word
        if not mnemonic_valid_24(trial):
            continue
        derivations += 1
        if first_bip44_address_fast(trial) == target_address:
            return word, derivations
    return None, derivations


def stage_a_survivors_24(words, pos_a, pos_b) -> int:
    """Counts checksum survivors over all word pairs at two
    positions of a 24-word phrase (no derivation), in
    entropy space: for positions inside the entropy (all
    but the last word), iterate the 2^22 field pairs, hash
    the 256-bit entropy, and compare its first byte with
    the checksum byte carried by the last word."""
    assert pos_a < 23 and pos_b < 23
    bits = 0
    for w in words:
        bits = bits << 11 | WORDS.index(w)
    checksum_byte = bits & 0xFF
    entropy = bits >> 8
    shift_a = 11 * (23 - pos_a) - 8
    shift_b = 11 * (23 - pos_b) - 8
    mask = ((0x7FF << shift_a) | (0x7FF << shift_b))
    base = entropy & ~mask
    count = 0
    sha256 = hashlib.sha256
    for a in range(2048):
        ea = base | (a << shift_a)
        for b in range(2048):
            e = ea | (b << shift_b)
            if sha256(e.to_bytes(32, "big")).digest()[0] == checksum_byte:
                count += 1
    return count


def words24_demo() -> dict:
    words = make_24()
    target = first_bip44_address_fast(words)
    damaged = list(words)
    damaged[3] = "?????"
    word, derivs = recover_one_word_24(damaged, 3, target)
    return {"words": len(words), "recovered": word,
            "correct": word == words[3], "derivations": derivs,
            "expected_survivors_2word": 2 ** 14}
