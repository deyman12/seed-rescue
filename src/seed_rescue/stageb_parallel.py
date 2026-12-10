"""Parallel Stage B: survivor derivations across processes.

Stage B is embarrassingly parallel - each checksum survivor's
derivation is independent. This module chunks the survivor
list across worker processes using the fast derivation, and
measures throughput against the sequential loop. The full
two-word Stage B (~262k survivors) remains an hours-scale
job, but the parallel rate is the number a recovery estimate
should be built from.
"""
import multiprocessing as mp

from seed_rescue.bench import timed


def _derive_chunk(args):
    from seed_rescue.fastderive import (
        first_bip44_address_fast,
    )
    chunk, damaged, pos_a, pos_b, target = args
    for idx, (a, b) in chunk:
        trial = list(damaged)
        trial[pos_a], trial[pos_b] = a, b
        if first_bip44_address_fast(trial) == target:
            return (a, b, idx)
    return None


def _args(survivors, damaged, pos_a, pos_b, target, workers):
    indexed = list(enumerate(survivors))
    chunks = [indexed[i::workers] for i in range(workers)]
    return [(c, damaged, pos_a, pos_b, target) for c in chunks]


def stage_b_parallel(survivors, damaged, pos_a, pos_b, target,
                     workers=2):
    jobs = _args(survivors, damaged, pos_a, pos_b, target, workers)
    with mp.Pool(workers) as pool:
        for result in pool.imap_unordered(_derive_chunk, jobs):
            if result is not None:
                return result
    return None


def throughput_demo(survivors, damaged, pos_a, pos_b, target,
                    workers=2) -> dict:
    from seed_rescue.fastderive import (
        first_bip44_address_fast,
    )

    def _seq():
        for a, b in survivors:
            trial = list(damaged)
            trial[pos_a], trial[pos_b] = a, b
            first_bip44_address_fast(trial)

    _, dt_seq = timed(_seq)
    jobs = _args(survivors, damaged, pos_a, pos_b,
                 "no-such-address", workers)
    _, dt_par = timed(_run_pool, jobs)
    n = len(survivors)
    return {"survivors": n,
            "sequential_per_sec": round(n / dt_seq, 1),
            "parallel_per_sec": round(n / dt_par, 1),
            "speedup": round(dt_seq / dt_par, 2)}


def _run_pool(jobs):
    with mp.Pool(len(jobs)) as pool:
        pool.map(_derive_chunk, jobs)
