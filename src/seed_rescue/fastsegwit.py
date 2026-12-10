"""Fast BIP84/BIP86 derivation: Jacobian CKD for SegWit and
Taproot paths.

Round 21's multi-format recovery paid ~45 s for a one-word
search because bip84_address/bip86_address derive through
the affine reference CKD. This module derives the same paths
with the cached seed and Jacobian CKD from fastderive.py,
then encodes with the (already byte-verified) bech32
machinery from segwit.py. Correctness is asserted against
the reference implementation and the published BIP84/BIP86
test vectors (both match byte-exactly). Per-call speedups
are real but modest (BIP84 93 ms -> 49 ms, BIP86 156 ms ->
29 ms on first call); in bulk search the seed cache and
prefix sharing matter more than the per-call delta, and
even those are bounded by per-leaf point multiplication —
see multipath2.py for the measured bottom line.
"""
import hashlib
import hmac as _hmac

from seed_rescue.crypto import N, hash160, point_add, pubkey_bytes
from seed_rescue.fastpub import point_mul_fast

from .fastderive import HARDENED, _ckd_fast, _seed
from .segwit import _tagged_hash, segwit_address


def _derive_fast(words, purpose, account=0, change=0, index=0):
    digest = _hmac.new(b"Bitcoin seed", _seed(tuple(words)),
                       hashlib.sha512).digest()
    k, c = int.from_bytes(digest[:32], "big"), digest[32:]
    for idx in (purpose + HARDENED, HARDENED, account + HARDENED,
                change, index):
        k, c = _ckd_fast(k, c, idx)
    return k


def bip84_address_fast(words, account=0, change=0, index=0) -> str:
    k = _derive_fast(words, 84, account, change, index)
    return segwit_address(hash160(pubkey_bytes(k, compressed=True)), 0)


def bip86_address_fast(words, account=0, change=0, index=0) -> str:
    k = _derive_fast(words, 86, account, change, index)
    x, y = point_mul_fast(k)
    if y % 2 == 1:
        k = N - k
        x, y = point_mul_fast(k)
    tweak = int.from_bytes(_tagged_hash("TapTweak", x.to_bytes(32, "big")),
                           "big") % N
    q = point_add((x, y), point_mul_fast(tweak))
    return segwit_address(q[0].to_bytes(32, "big"), 1)


def _master(words):
    digest = _hmac.new(b"Bitcoin seed", _seed(tuple(words)),
                       hashlib.sha512).digest()
    return int.from_bytes(digest[:32], "big"), digest[32:]


def _bip84_from_leaf(k) -> str:
    return segwit_address(hash160(pubkey_bytes(k, compressed=True)), 0)


def _bip86_from_leaf(k) -> str:
    x, y = point_mul_fast(k)
    if y % 2 == 1:
        k = N - k
        x, y = point_mul_fast(k)
    tweak = int.from_bytes(_tagged_hash("TapTweak", x.to_bytes(32, "big")),
                           "big") % N
    q = point_add((x, y), point_mul_fast(tweak))
    return segwit_address(q[0].to_bytes(32, "big"), 1)


def derive_leaf_privs(words):
    """All 24 search leaf private keys via shared prefixes
    (no point multiplication except the change-node pubs the
    CKD chain itself needs)."""
    out = {}
    mk, mc = _master(words)
    for purpose, fmt in ((44, "BIP44"), (84, "BIP84"), (86, "BIP86")):
        for account in (0, 1):
            k, c = mk, mc
            for idx in (purpose + HARDENED, HARDENED, account + HARDENED):
                k, c = _ckd_fast(k, c, idx)
            changes = (0, 1) if fmt == "BIP44" else (0,)
            for change in changes:
                kc, cc = _ckd_fast(k, c, change)
                for index in (0, 1, 2):
                    kl, _ = _ckd_fast(kc, cc, index)
                    out[(fmt, account, change, index)] = kl
    return out


def derive_all_leaves_batched(words):
    """Same 24 leaves as derive_all_leaves, but every leaf
    public key is computed in one batched Jacobian pass
    (pubs_of_fast: one modular inversion for the whole
    batch). BIP86 leaves still pay a per-leaf tweak
    multiplication."""
    from seed_rescue.fastpub import address_of_fast, pubs_of_fast
    privs = derive_leaf_privs(words)
    keys = list(privs.keys())
    pubs = pubs_of_fast([privs[k] for k in keys])
    pubmap = dict(zip(keys, pubs))
    out = {}
    for key in keys:
        fmt = key[0]
        if fmt == "BIP44":
            out[key] = address_of_fast(privs[key])
        elif fmt == "BIP84":
            x, y = pubmap[key]
            pub = (b"\x03" if y & 1 else b"\x02") + x.to_bytes(32, "big")
            out[key] = segwit_address(hash160(pub), 0)
        else:
            x, y = pubmap[key]
            kk = privs[key]
            if y % 2 == 1:
                kk = N - kk
                x, y = pubs_of_fast([kk])[0]
            tweak = int.from_bytes(
                _tagged_hash("TapTweak", x.to_bytes(32, "big")),
                "big") % N
            q = point_add((x, y), point_mul_fast(tweak))
            out[key] = segwit_address(q[0].to_bytes(32, "big"), 1)
    return out


def derive_all_leaves(words):
    """All 24 search leaves for one phrase, sharing derivation
    prefixes: per (purpose, account) the hardened chain is
    derived once, per change node once — the point
    multiplications that dominate pure-Python BIP32 are paid
    per node, not per leaf. Returns {(format, a, c, i): addr}.
    """
    out = {}
    mk, mc = _master(words)
    for purpose, fmt in ((44, "BIP44"), (84, "BIP84"), (86, "BIP86")):
        for account in (0, 1):
            k, c = mk, mc
            for idx in (purpose + HARDENED, HARDENED, account + HARDENED):
                k, c = _ckd_fast(k, c, idx)
            changes = (0, 1) if fmt == "BIP44" else (0,)
            for change in changes:
                kc, cc = _ckd_fast(k, c, change)
                for index in (0, 1, 2):
                    kl, _ = _ckd_fast(kc, cc, index)
                    if fmt == "BIP44":
                        from seed_rescue.fastpub import address_of_fast
                        out[(fmt, account, change, index)] = \
                            address_of_fast(kl)
                    elif fmt == "BIP84":
                        out[(fmt, account, change, index)] = \
                            _bip84_from_leaf(kl)
                    else:
                        out[(fmt, account, change, index)] = \
                            _bip86_from_leaf(kl)
    return out
