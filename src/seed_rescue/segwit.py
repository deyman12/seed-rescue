"""SegWit (BIP84) and Taproot (BIP86) address templates.

Recovery workbenches must aim at the right address type: the
same lab mnemonic yields a P2PKH address (Experiment 05), a
native SegWit address here, and a Taproot address here - all
from one seed. Bech32/Bech32m and the Taproot tweak are
implemented from the BIPs and checked against public test
vectors in the test suite.
"""
import hashlib

from seed_rescue.bip import ckd_priv, seed_from_mnemonic
from seed_rescue.crypto import G, hash160, point_add, point_mul, pubkey_bytes

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
HARDENED = 0x80000000


def _polymod(values):
    chk = 1
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    return chk


def _hrp_expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convertbits(data, frombits, tobits, pad=True):
    acc = bits = 0
    out = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if pad:
        if bits:
            out.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return out


def bech32_encode(hrp, data5, spec="bech32"):
    const = 1 if spec == "bech32" else 0x2BC830A3
    values = _hrp_expand(hrp) + data5
    polymod = _polymod(values + [0] * 6) ^ const
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(CHARSET[d] for d in data5 + checksum)


def segwit_address(pubkey_hash160: bytes, version=0, hrp="bc"):
    spec = "bech32" if version == 0 else "bech32m"
    data = [version] + _convertbits(pubkey_hash160, 8, 5)
    return bech32_encode(hrp, data, spec)


def _master(seed: bytes):
    import hmac as _hmac
    digest = _hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    return int.from_bytes(digest[:32], "big"), digest[32:]


def _derive(words, purpose: int, account=0, change=0, index=0):
    k, c = _master(seed_from_mnemonic(words))
    for idx in (purpose + HARDENED, HARDENED, account + HARDENED, change, index):
        k, c = ckd_priv(k, c, idx)
    return k


def bip84_address(words, account=0, change=0, index=0) -> str:
    k = _derive(words, 84, account, change, index)
    return segwit_address(hash160(pubkey_bytes(k, compressed=True)), 0)


def _tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def bip86_address(words, account=0, change=0, index=0) -> str:
    from seed_rescue.crypto import N, P
    k = _derive(words, 86, account, change, index)
    x, y = point_mul(k)
    if y % 2 == 1:
        internal = N - k  # even-Y representative
        x, y = point_mul(internal)
    tweak = int.from_bytes(_tagged_hash("TapTweak", x.to_bytes(32, "big")), "big")
    q = point_add((x, y), point_mul(tweak % N))
    return segwit_address(q[0].to_bytes(32, "big"), 1)
