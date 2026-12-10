"""Feasibility estimation before any recovery search starts.

Counts are exact combinatorics over the BIP39 wordlist and the
checksum survival for the phrase length (1-in-16 at 12 words,
1-in-64 at 18, 1-in-256 at 24); derivation cost is the caller's
measured per-derivation time.
"""
from seed_rescue.bip import WORDS, checksum_bits

W = len(WORDS)


def estimate(missing_words: int, seconds_per_derivation: float = 0.04,
             words: int = 12) -> dict:
    divisor = 1 << checksum_bits(words)
    if missing_words == 1:
        candidates = W
        survivors = W // divisor
    elif missing_words == 2:
        candidates = W * W
        survivors = candidates // divisor
    elif missing_words == 3:
        candidates = W ** 3
        survivors = candidates // divisor
    else:
        raise ValueError("estimator covers 1-3 missing words")
    hours = survivors * seconds_per_derivation / 3600
    verdict = ("practical" if hours < 1 else
               "hours-scale; optimized tooling advised" if hours < 100 else
               "impractical for this workbench")
    return {"missing": missing_words, "words": words, "candidates": candidates,
            "checksum_survivors": survivors,
            "estimated_hours": round(hours, 2), "verdict": verdict}
