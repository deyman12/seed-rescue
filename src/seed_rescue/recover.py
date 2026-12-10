"""Recovery orchestration: the engines behind the CLI.

Every search is a match against an address the owner already
knows (typically the wallet's first receiving address). All
work is local and offline; nothing here transmits anything.
"""
import multiprocessing as mp
import time

from seed_rescue.bip import WORDS, mnemonic_valid
from seed_rescue.fastsegwit import derive_all_leaves_batched
from seed_rescue.multipath2 import SEARCH_ORDER, _describe, recover_multiformat
from seed_rescue.stagea import stage_a_fast
from seed_rescue.words24 import mnemonic_valid_24

BLANKS = {"_", "?", "*"}


def parse_phrase(text):
    """Splits a phrase string; blank markers become None.
    Returns (words_with_None, blank_positions)."""
    tokens = text.split()
    words, blanks = [], []
    for i, tok in enumerate(tokens):
        if tok in BLANKS:
            words.append(None)
            blanks.append(i)
        else:
            words.append(tok)
    return words, blanks


def _check_words(words, blanks):
    known = [w for w in words if w is not None]
    bad = [w for w in known if w not in WORDS]
    if bad:
        raise ValueError(f"words not in the BIP39 English list: {bad}")
    if len(words) not in (12, 24):
        raise ValueError(f"expected 12 or 24 words, got {len(words)}")


def _derive_chunk(args):
    chunk, damaged, pos_a, pos_b, target = args
    hits = []
    for idx, (wa, wb) in chunk:
        trial = list(damaged)
        trial[pos_a], trial[pos_b] = wa, wb
        leaves = derive_all_leaves_batched(trial)
        for key in SEARCH_ORDER:
            if leaves[key] == target:
                hits.append((idx, wa, wb, _describe(*key)))
                return hits
    return hits


def recover_two_words(words, blanks, target, jobs=2, log=print):
    """Two missing words, 12-word phrase, all formats/paths.
    Stage A filters by checksum; stage B derives in parallel
    with progress. Returns (pair, path_description, stats)."""
    pos_a, pos_b = blanks
    damaged = [w if w is not None else WORDS[0] for w in words]
    known = [w for w in words if w is not None]
    t0 = time.time()
    survivors = stage_a_fast(damaged, pos_a, pos_b, known)
    log(f"stage A: {len(survivors):,} checksum survivors "
        f"in {time.time() - t0:.1f} s")
    indexed = list(enumerate(survivors))
    chunks = [indexed[i::jobs] for i in range(jobs)]
    jobs_args = [(c, damaged, pos_a, pos_b, target) for c in chunks]
    done = 0
    t1 = time.time()
    with mp.Pool(jobs) as pool:
        for hits in pool.imap_unordered(_derive_chunk, jobs_args):
            done += 1
            if hits:
                idx, wa, wb, desc = hits[0]
                return (wa, wb), desc, {
                    "survivors": len(survivors),
                    "survivor_index": idx,
                    "seconds": round(time.time() - t1, 1)}
            if done % 1 == 0:
                log(f"stage B: worker {done}/{jobs} finished a slice; "
                    f"{time.time() - t1:.0f} s elapsed")
    return None, None, {"survivors": len(survivors),
                        "seconds": round(time.time() - t1, 1)}


def _recover_one_word_24(damaged, pos, target):
    """One missing word in a 24-word phrase, all formats."""
    derivations = 0
    for word in WORDS:
        trial = list(damaged)
        trial[pos] = word
        if not mnemonic_valid_24(trial):
            continue
        leaves = derive_all_leaves_batched(trial)
        for key in SEARCH_ORDER:
            derivations += 1
            if leaves[key] == target:
                return word, _describe(*key), derivations
    return None, None, derivations


def recover(words, blanks, target, jobs=2, log=print):
    """Dispatches on phrase length and blank count.
    Returns (found_words_tuple, path_description, stats)."""
    _check_words(words, blanks)
    if len(blanks) == 1:
        pos = blanks[0]
        damaged = [w if w is not None else WORDS[0] for w in words]
        if len(words) == 24:
            word, desc, n = _recover_one_word_24(damaged, pos, target)
            stats = {"derivations": n}
        else:
            word, desc, n = recover_multiformat(damaged, pos, target)
            stats = {"derivations": n}
        return ((word,) if word else None), desc, stats
    if len(blanks) == 2:
        if len(words) == 24:
            from seed_rescue.stageb24 import search_stageb24
            pair, checked, secs = search_stageb24(
                [w if w is not None else WORDS[0] for w in words],
                {target}, pos_a=blanks[0], pos_b=blanks[1],
                mode="full")
            if pair:
                return pair, "24-word multi-format search", {
                    "survivors_checked": checked, "seconds": secs}
            return None, None, {"survivors_checked": checked,
                                "seconds": secs}
        return recover_two_words(words, blanks, target, jobs=jobs, log=log)
    raise ValueError("recover supports exactly 1 or 2 blank words; "
                     "see `seed-rescue estimate` for why more is not offered")
