"""Feasibility estimation before any recovery search starts.

Counts are exact combinatorics over the BIP39 wordlist and the
1-in-16 checksum survival for 12-word phrases; derivation cost
is the caller's measured per-derivation time.
"""
from seed_rescue.bip import WORDS

W = len(WORDS)


def estimate(missing_words: int, seconds_per_derivation: float = 0.04) -> dict:
    if missing_words == 1:
        candidates = W
        survivors = W // 16
    elif missing_words == 2:
        candidates = W * W
        survivors = candidates // 16
    elif missing_words == 3:
        candidates = W ** 3
        survivors = candidates // 16
    else:
        raise ValueError("estimator covers 1-3 missing words")
    hours = survivors * seconds_per_derivation / 3600
    verdict = ("practical" if hours < 1 else
               "hours-scale; optimized tooling advised" if hours < 100 else
               "impractical for this workbench")
    return {"missing": missing_words, "candidates": candidates,
            "checksum_survivors": survivors,
            "estimated_hours": round(hours, 2), "verdict": verdict}
