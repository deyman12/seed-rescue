"""Recovery orchestration: the engines behind the CLI.

Every search is a match against an address the owner already
knows (typically the wallet's first receiving address). All
work is local and offline; nothing here transmits anything.
"""
import hashlib
import json
import multiprocessing as mp
import os
import time

from seed_rescue.bip import (WORDS, checksum_bits,
                            mnemonic_valid_any,
                            seed_from_mnemonic)
from seed_rescue.formats import first_addresses_from_seed
from seed_rescue.fastsegwit import derive_all_leaves_batched
from seed_rescue.multipath2 import SEARCH_ORDER, _describe, recover_multiformat
from seed_rescue.stagea import stage_a_fast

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
    if len(words) not in (12, 18, 24):
        raise ValueError(
            f"expected 12, 18 or 24 words, got {len(words)}")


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


def survivor_pairs_any(words, pos_a, pos_b):
    """All checksum-survivor word pairs at two blank
    positions of an 18- or 24-word phrase, enumerated in
    entropy space. When neither blank is the last word the
    checksum bits are known, so each pair costs one
    SHA-256 of the entropy; when a blank is the last word
    the checksum is partly unknown and pairs are checked
    in combined-bit space instead."""
    n = len(words)
    cs_bits = checksum_bits(n)
    entropy_bits = n * 11 - cs_bits
    sha256 = hashlib.sha256
    if pos_b < n - 1:
        bits = 0
        for w in words:
            bits = bits << 11 | WORDS.index(w)
        cs_target = bits & ((1 << cs_bits) - 1)
        entropy = bits >> cs_bits
        shift_a = 11 * (n - 1 - pos_a) - cs_bits
        shift_b = 11 * (n - 1 - pos_b) - cs_bits
        mask = (0x7FF << shift_a) | (0x7FF << shift_b)
        base = entropy & ~mask
        nbytes = entropy_bits // 8
        shift_cs = 8 - cs_bits
        pairs = []
        for a in range(2048):
            ea = base | (a << shift_a)
            wa = WORDS[a]
            for b in range(2048):
                e = ea | (b << shift_b)
                if sha256(e.to_bytes(nbytes, "big")).digest()[0] \
                        >> shift_cs == cs_target:
                    pairs.append((wa, WORDS[b]))
        return pairs
    pairs = []
    trial = list(words)
    for wa in WORDS:
        trial[pos_a] = wa
        for wb in WORDS:
            trial[pos_b] = wb
            if mnemonic_valid_any(trial):
                pairs.append((wa, wb))
    return pairs


def recover_two_words(words, blanks, target, jobs=2, log=print,
                      state_path=None):
    """Two missing words, 12- or 18-word phrase, all
    formats/paths.
    Stage A filters by checksum; stage B derives survivors
    in sequential chunks. With state_path, progress is
    checkpointed to a JSON file after every chunk, so an
    interrupted search resumes where it stopped instead of
    starting over. Returns (pair, path_description, stats)."""
    pos_a, pos_b = blanks
    damaged = [w if w is not None else WORDS[0] for w in words]
    t0 = time.time()
    # stage_a_fast reads fixed slots by position, so it
    # needs the full-length template, not the filtered
    # known words (v1.0.0 passed the filtered list and
    # produced a wrong survivor set for most blank
    # positions; found by the v1.1 resume test)
    if len(words) == 12:
        survivors = stage_a_fast(damaged, pos_a, pos_b, damaged)
    else:
        survivors = survivor_pairs_any(damaged, pos_a, pos_b)
    log(f"stage A: {len(survivors):,} checksum survivors "
        f"in {time.time() - t0:.1f} s")
    fingerprint = hashlib.sha256(
        (" ".join(w or "_" for w in words) + "|" + target)
        .encode()).hexdigest()
    start = 0
    if state_path and os.path.exists(state_path):
        try:
            state = json.load(open(state_path, encoding="utf-8"))
            if state.get("fingerprint") == fingerprint:
                start = int(state.get("next_index", 0))
                log(f"resuming from survivor {start:,} "
                    f"of {len(survivors):,}")
        except (ValueError, OSError):
            log("state file unreadable; starting from zero")
    indexed = list(enumerate(survivors))[start:]
    chunk_size = 2000
    chunks = [indexed[i:i + chunk_size]
              for i in range(0, len(indexed), chunk_size)]
    t1 = time.time()
    checked = start
    with mp.Pool(jobs) as pool:
        for chunk, hits in zip(
                chunks,
                pool.imap(_derive_chunk,
                          [(c, damaged, pos_a, pos_b, target)
                           for c in chunks])):
            checked = chunk[-1][0] + 1
            if hits:
                idx, wa, wb, desc = hits[0]
                if state_path and os.path.exists(state_path):
                    os.remove(state_path)
                return (wa, wb), desc, {
                    "survivors": len(survivors),
                    "survivor_index": idx,
                    "seconds": round(time.time() - t1, 1)}
            if state_path:
                with open(state_path, "w", encoding="utf-8") as fh:
                    json.dump({"fingerprint": fingerprint,
                               "next_index": checked,
                               "survivors": len(survivors)}, fh)
            log(f"stage B: {checked:,}/{len(survivors):,} "
                f"survivors checked; "
                f"{time.time() - t1:.0f} s elapsed")
    if state_path and os.path.exists(state_path):
        os.remove(state_path)
    return None, None, {"survivors": len(survivors),
                        "seconds": round(time.time() - t1, 1)}


def recover_word_and_passphrase(words, blanks, target,
                                candidates, log=print):
    """One missing word AND a forgotten passphrase: every
    checksum survivor crossed with every passphrase
    candidate, checked in all three formats. Cost is
    survivors x candidates derivations - the estimate is
    printed before the search starts. Two missing words
    plus a passphrase is not offered: the product is too
    large to be honest about. Returns
    ((word, passphrase), format, stats)."""
    if len(blanks) != 1:
        raise ValueError(
            "combined search supports exactly 1 missing word; "
            "2 missing words plus a passphrase is beyond a "
            "feasible product search")
    pos = blanks[0]
    valid = mnemonic_valid_any
    survivors = []
    for word in WORDS:
        trial = list(words)
        trial[pos] = word
        if valid(trial):
            survivors.append(word)
    total = len(survivors) * len(candidates)
    log(f"combined search: {len(survivors)} checksum survivors "
        f"x {len(candidates)} passphrase candidates = "
        f"{total:,} derivations")
    t0 = time.time()
    tried = 0
    for word in survivors:
        trial = list(words)
        trial[pos] = word
        for cand in candidates:
            tried += 1
            addrs = first_addresses_from_seed(
                seed_from_mnemonic(trial, cand))
            for fmt, addr in addrs.items():
                if addr == target:
                    return (word, cand), fmt, {
                        "derivations": tried,
                        "seconds": round(time.time() - t0, 1)}
    return None, None, {"derivations": tried,
                        "seconds": round(time.time() - t0, 1)}


def _recover_one_word_any(damaged, pos, target):
    """One missing word in an 18- or 24-word phrase, all
    formats."""
    derivations = 0
    for word in WORDS:
        trial = list(damaged)
        trial[pos] = word
        if not mnemonic_valid_any(trial):
            continue
        leaves = derive_all_leaves_batched(trial)
        for key in SEARCH_ORDER:
            derivations += 1
            if leaves[key] == target:
                return word, _describe(*key), derivations
    return None, None, derivations


def recover(words, blanks, target, jobs=2, log=print,
            state_path=None):
    """Dispatches on phrase length and blank count.
    Returns (found_words_tuple, path_description, stats)."""
    _check_words(words, blanks)
    if len(blanks) == 1:
        pos = blanks[0]
        damaged = [w if w is not None else WORDS[0] for w in words]
        if len(words) != 12:
            word, desc, n = _recover_one_word_any(damaged, pos, target)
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
        return recover_two_words(words, blanks, target, jobs=jobs,
                                 log=log, state_path=state_path)
    raise ValueError("recover supports exactly 1 or 2 blank words; "
                     "see `seed-rescue estimate` for why more is not offered")
