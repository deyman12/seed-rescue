"""Fast BIP44 derivation for recovery search loops.

The reference derivation (Experiment 05) pays, per candidate
phrase: one PBKDF2 (unavoidable - every candidate phrase has a
different seed), plus three affine scalar multiplications in
CKD and address encoding at ~11 ms each. This module caches
seeds per phrase and swaps the multiplications for labcore's
Jacobian arithmetic (~3 ms each), roughly halving the measured
Stage B derivation cost. The addresses produced are asserted
identical to the reference implementation in the test suite.
"""
import hashlib
import hmac as _hmac
from functools import lru_cache

from seed_rescue.bip import seed_from_mnemonic
from seed_rescue.crypto import N
from seed_rescue.fastpub import address_of_fast, pub_of_fast

HARDENED = 0x80000000


@lru_cache(maxsize=1024)
def _seed(words_tuple):
    return seed_from_mnemonic(list(words_tuple))


def _ckd_fast(k, c, index):
    if index >= HARDENED:
        data = b"\x00" + k.to_bytes(32, "big") + index.to_bytes(4, "big")
    else:
        x, y = pub_of_fast(k)
        pub = (b"\x03" if y & 1 else b"\x02") + x.to_bytes(32, "big")
        data = pub + index.to_bytes(4, "big")
    digest = _hmac.new(c, data, hashlib.sha512).digest()
    return (int.from_bytes(digest[:32], "big") + k) % N, digest[32:]


def first_bip44_address_fast(words) -> str:
    digest = _hmac.new(b"Bitcoin seed", _seed(tuple(words)),
                       hashlib.sha512).digest()
    k, c = int.from_bytes(digest[:32], "big"), digest[32:]
    for index in (44 + HARDENED, HARDENED, HARDENED, 0, 0):
        k, c = _ckd_fast(k, c, index)
    return address_of_fast(k)
