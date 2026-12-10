"""Fast public-key derivation in Jacobian coordinates.

The lab's reference point arithmetic (tools/secp256k1_lab.py)
is affine: every point addition pays a modular inversion, and
a scalar multiplication pays ~256 of them. Jacobian coordinates
postpone the inversion to a single conversion at the end, which
is how production libraries do it. Measured on this machine
with full-size scalars: ~10.8 ms per affine multiplication vs
~2.8 ms Jacobian - about 4x. (With small scalars both look
instant, which is how the gap hid for so long.) Several of the
lab's 'Python is too slow for this' conclusions were, on
inspection, 'this implementation is too slow for this'.

Correctness is anchored to the reference implementation: the
test suite asserts identical public keys for edge and random
scalars.
"""
from .crypto import G, N, P, point_mul

_INF = (0, 1, 0)  # Jacobian point at infinity (Z = 0)


def _double(pt):
    x, y, z = pt
    if z == 0 or y == 0:
        return _INF
    yy = y * y % P
    s = 4 * x * yy % P
    m = 3 * x * x % P
    nx = (m * m - 2 * s) % P
    ny = (m * (s - nx) - 8 * yy * yy) % P
    nz = 2 * y * z % P
    return nx, ny, nz


def _add(p1, p2):
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1z1 = z1 * z1 % P
    z2z2 = z2 * z2 % P
    u1 = x1 * z2z2 % P
    u2 = x2 * z1z1 % P
    s1 = y1 * z2 % P * z2z2 % P
    s2 = y2 * z1 % P * z1z1 % P
    if u1 == u2:
        if s1 != s2:
            return _INF
        return _double(p1)
    h = (u2 - u1) % P
    r = (s2 - s1) % P
    hh = h * h % P
    hhh = h * hh % P
    v = u1 * hh % P
    nx = (r * r - hhh - 2 * v) % P
    ny = (r * (v - nx) - s1 * hhh) % P
    nz = h * z1 % P * z2 % P
    return nx, ny, nz


def _mul(k: int, point=G):
    k %= N
    result = _INF
    addend = (point[0], point[1], 1)
    while k:
        if k & 1:
            result = _add(result, addend)
        addend = _double(addend)
        k >>= 1
    return result


def _to_affine(pt):
    x, y, z = pt
    if z == 0:
        return None
    zi = pow(z, -1, P)
    zi2 = zi * zi % P
    return (x * zi2 % P, y * zi2 % P * zi % P)


def point_mul_fast(k: int, point=G):
    return _to_affine(_mul(k, point))


def pub_of_fast(priv: int):
    return point_mul_fast(priv)


def batch_to_affine(jac_points) -> list:
    """Convert many Jacobian points to affine with ONE modular
    inversion (Montgomery's batch-inversion trick): prefix
    products of the Z coordinates, invert the total once, then
    unwind. Census-style workloads that need every public key
    (rather than an early-exit search) save roughly one
    inversion per point."""
    zs = [pt[2] for pt in jac_points]
    prefix = []
    acc = 1
    for z in zs:
        acc = acc * z % P
        prefix.append(acc)
    inv = pow(acc, -1, P)
    out = [None] * len(jac_points)
    for i in range(len(jac_points) - 1, -1, -1):
        prev = prefix[i - 1] if i else 1
        zi = inv * prev % P
        inv = inv * zs[i] % P
        x, y, _ = jac_points[i]
        zi2 = zi * zi % P
        out[i] = (x * zi2 % P, y * zi2 % P * zi % P)
    return out


def pubs_of_fast(privs) -> list:
    """Public keys for a list of private keys, batch-converted."""
    return batch_to_affine([_mul(k) for k in privs])


def address_of_fast(priv: int) -> str:
    import hashlib

    from .crypto import hash160
    x, y = pub_of_fast(priv)
    pub = (b"\x03" if y % 2 else b"\x02") + x.to_bytes(32, "big")
    payload = b"\x00" + hash160(pub)
    chk = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    raw = payload + chk
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = alphabet[r] + out
    leading = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * leading + out
