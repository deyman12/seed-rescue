"""First addresses in the three common formats, from raw
seed bytes - so passphrase variants (which change the
seed) can be checked in every format, not just BIP44."""
import hashlib
import hmac as _hmac

from seed_rescue.bip import ckd_priv
from seed_rescue.crypto import N, hash160, p2pkh_address, point_add, point_mul, pubkey_bytes
from seed_rescue.segwit import _tagged_hash, segwit_address

HARDENED = 0x80000000


def _leaf(seed: bytes, purpose: int) -> int:
    digest = _hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    k, c = int.from_bytes(digest[:32], "big"), digest[32:]
    for idx in (purpose + HARDENED, HARDENED, HARDENED, 0, 0):
        k, c = ckd_priv(k, c, idx)
    return k


def first_addresses_from_seed(seed: bytes) -> dict:
    """{'BIP44': ..., 'BIP84': ..., 'BIP86': ...} at
    m/purpose'/0'/0'/0/0."""
    out = {}
    out["BIP44"] = p2pkh_address(_leaf(seed, 44))
    k84 = _leaf(seed, 84)
    out["BIP84"] = segwit_address(
        hash160(pubkey_bytes(k84, compressed=True)), 0)
    k86 = _leaf(seed, 86)
    x, y = point_mul(k86)
    if y % 2 == 1:
        k86 = N - k86
        x, y = point_mul(k86)
    tweak = int.from_bytes(
        _tagged_hash("TapTweak", x.to_bytes(32, "big")),
        "big") % N
    q = point_add((x, y), point_mul(tweak))
    out["BIP86"] = segwit_address(q[0].to_bytes(32, "big"), 1)
    return out
