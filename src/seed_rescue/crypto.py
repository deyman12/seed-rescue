"""secp256k1 primitives (vendored from the verified lab tools)."""
from seed_rescue._secp import (  # noqa: F401
    G, N, P, b58check, ecdsa_sign, hash160, p2pkh_address,
    point_add, point_mul, pubkey_bytes, recover_from_nonce_reuse, wif,
)


def address_of(key: int) -> str:
    return p2pkh_address(key)


def pub_of(key: int):
    return point_mul(key)
