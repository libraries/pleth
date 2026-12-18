import pleth.secp256k1


def sign(prikey: pleth.secp256k1.Fr, m: pleth.secp256k1.Fr) -> tuple[pleth.secp256k1.Fr, pleth.secp256k1.Fr, int]:
    # https://www.secg.org/sec1-v2.pdf
    # 4.1.3 Signing Operation
    for _ in range(64):
        k = pleth.secp256k1.Fr.random()
        R = pleth.secp256k1.G * k
        r = pleth.secp256k1.Fr(R.x.n)
        if r.n == 0:
            continue
        s = (m + prikey * r) / k
        if s.n == 0:
            continue
        v = 0
        if R.y.n & 1 == 1:
            v |= 1
        if R.x.n >= pleth.secp256k1.N:
            v |= 2
        return r, s, v
    raise Exception('unreachable')


def verify(pubkey: pleth.secp256k1.Pt, m: pleth.secp256k1.Fr, r: pleth.secp256k1.Fr, s: pleth.secp256k1.Fr) -> bool:
    # https://www.secg.org/sec1-v2.pdf
    # 4.1.4 Verifying Operation
    if r.n == 0 or s.n == 0:
        return False
    a = m / s
    b = r / s
    R = pleth.secp256k1.G * a + pubkey * b
    if R == pleth.secp256k1.I:
        return False
    return r == pleth.secp256k1.Fr(R.x.n)


def pubkey(m: pleth.secp256k1.Fr, r: pleth.secp256k1.Fr, s: pleth.secp256k1.Fr, v: int) -> pleth.secp256k1.Pt:
    # https://www.secg.org/sec1-v2.pdf
    # 4.1.6 Public Key Recovery Operation
    assert v in [0, 1, 2, 3]
    x_int = r.n + (pleth.secp256k1.N if v & 2 else 0)
    assert x_int < pleth.secp256k1.P
    x = pleth.secp256k1.Fq(x_int)
    z = x * x * x + pleth.secp256k1.A * x + pleth.secp256k1.B
    y = z ** ((pleth.secp256k1.P + 1) // 4)
    if v & 1 != y.n & 1:
        y = -y
    R = pleth.secp256k1.Pt(x, y)
    return (R * s - pleth.secp256k1.G * m) / r
