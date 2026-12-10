"""Two missing words, 24-word phrase, multi-format target:
the full Stage B that the 12-word arithmetic forbade.

Round 26 measured the opening: a 24-word phrase's 8-bit
checksum leaves only 16,232 Stage A survivors (vs 261,955
at 12 words). This module walks them, deriving each
survivor's BIP44 and BIP84 addresses with the batched leaf
pipeline and checking both against the owner's target
records. At the measured survivor count this is a
minutes-scale job, not the 12-word case's half hour -
the longer phrase is the cheaper recovery, end to end.
"""
import hashlib
import json
import time
from pathlib import Path

from seed_rescue.bip import WORDS

from .fastsegwit import derive_all_leaves_batched
from .words24 import make_24, mnemonic_valid_24

POS_A, POS_B = 2, 7


def survivor_pairs(words, pos_a=POS_A, pos_b=POS_B):
    """Yields (word_a, word_b) checksum-survivor pairs in
    entropy space (positions inside the entropy only)."""
    bits = 0
    for w in words:
        bits = bits << 11 | WORDS.index(w)
    checksum_byte = bits & 0xFF
    entropy = bits >> 8
    shift_a = 11 * (23 - pos_a) - 8
    shift_b = 11 * (23 - pos_b) - 8
    mask = (0x7FF << shift_a) | (0x7FF << shift_b)
    base = entropy & ~mask
    sha256 = hashlib.sha256
    for a in range(2048):
        ea = base | (a << shift_a)
        for b in range(2048):
            e = ea | (b << shift_b)
            if sha256(e.to_bytes(32, "big")).digest()[0] == checksum_byte:
                yield WORDS[a], WORDS[b]


def _addresses_of(words):
    leaves = derive_all_leaves_batched(words)
    return set(leaves.values())


def _quick_addresses(words):
    """The two leaves an owner's records most often name:
    BIP84 account 0 / external / index 0 and the BIP44
    equivalent. ~60 ms per survivor vs ~460 ms for the
    full 24-leaf batch - the quick phase is how a real
    search starts; the full phase is the fallback."""
    from .fastderive import first_bip44_address_fast
    from .fastsegwit import bip84_address_fast
    return {bip84_address_fast(words, 0, 0, 0),
            first_bip44_address_fast(words)}


def search_stageb24(words, targets, pos_a=POS_A, pos_b=POS_B,
                    limit=None, progress_path=None, mode="quick"):
    """Walks survivors until a derived address hits the
    target set. Returns (pair, survivor_index, seconds).
    mode 'quick' checks two leaves per survivor; 'full'
    checks all 24 batched leaves."""
    t0 = time.time()
    damaged = list(words)
    checked = 0
    derive = _quick_addresses if mode == "quick" else _addresses_of
    for wa, wb in survivor_pairs(words, pos_a, pos_b):
        trial = list(damaged)
        trial[pos_a] = wa
        trial[pos_b] = wb
        checked += 1
        if derive(trial) & targets:
            return (wa, wb), checked, round(time.time() - t0, 1)
        if progress_path and checked % 2000 == 0:
            Path(progress_path).write_text(json.dumps(
                {"stage": "searching", "mode": mode,
                 "checked": checked,
                 "elapsed": round(time.time() - t0, 1)}))
        if limit and checked >= limit:
            break
    return None, checked, round(time.time() - t0, 1)


def demo_targets(words):
    """The owner's records for the demo wallet: its BIP84
    receiving address (first leaf of the batched map whose
    path is the BIP84 account-0 external index-0 leaf is
    derived separately for an exact target)."""
    from .fastsegwit import bip84_address_fast
    return {bip84_address_fast(words, 0, 0, 0)}


def stageb24_demo(limit=None, mode="quick"):
    words = make_24()
    targets = demo_targets(words)
    pair, idx, secs = search_stageb24(
        words, targets, limit=limit, mode=mode,
        progress_path=str(Path.cwd() / "stageb24_status.json"))
    return {"found": pair, "survivor_index": idx,
            "seconds": secs,
            "correct": pair == (words[POS_A], words[POS_B])}
