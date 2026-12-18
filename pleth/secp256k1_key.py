import itertools
import json

import pleth.keccak
import pleth.secp256k1


class PriKey:
    def __init__(self, n: int) -> None:
        assert n > 0
        assert n < pleth.secp256k1.N
        self.n = n

    def __eq__(self, other) -> bool:
        return self.n == other.n

    def __repr__(self) -> str:
        return json.dumps(self.json())

    def ec(self) -> pleth.secp256k1.Fr:
        # Convert the private key to secp256k1 field representation.
        return pleth.secp256k1.Fr(self.n)

    @classmethod
    def ec_decode(cls, data: pleth.secp256k1.Fr) -> PriKey:
        # Convert the secp256k1 field representation to private key.
        return PriKey(data.n)

    def hex(self) -> str:
        # Convert the private key to hex representation.
        return self.n.to_bytes(32).hex()

    @classmethod
    def hex_decode(cls, data: str) -> PriKey:
        # Convert the hex representation to private key.
        return PriKey(int.from_bytes(bytearray.fromhex(data)))

    def json(self) -> dict[str, str]:
        return {
            'n': f'{self.n:064x}',
        }

    def pubkey(self) -> PubKey:
        pubkey = pleth.secp256k1.G * pleth.secp256k1.Fr(self.n)
        return PubKey(pubkey.x.n, pubkey.y.n)

    @classmethod
    def random(cls) -> PriKey:
        return PriKey(pleth.secp256k1.Fr.random().n)

    def sign(self, data: bytearray) -> bytearray:
        assert len(data) == 32
        m = pleth.secp256k1.Fr(int.from_bytes(data))
        for _ in itertools.repeat(0):
            r, s, v = pleth.secp256k1_ecdsa.sign(pleth.secp256k1.Fr(self.n), m)
            # https://ethereum.github.io/yellowpaper/paper.pdf, Appendix F. Signing Transactions.
            # We declare that an ECDSA signature is invalid unless all the following conditions are true:
            # 1) 0 < r < secp256k1n
            # 2) 0 < s < secp256k1n / 2 + 1
            # 3) v ∈ {0, 1}
            # There is only a small probability that v will get 2 and 3.
            if v > 1:
                continue
            # Here we adjust the sign of s.
            # Doc: https://ethereum.stackexchange.com/questions/55245/why-is-s-in-transaction-signature-limited-to-n-21
            if s.n * 2 >= pleth.secp256k1.N:
                s = -s
                v = 1 - v
            return bytearray(r.n.to_bytes(32)) + bytearray(s.n.to_bytes(32)) + bytearray([v])
        raise Exception


class PubKey:
    def __init__(self, x: int, y: int) -> None:
        assert x >= 0
        assert x < pleth.secp256k1.P
        assert y >= 0
        assert y < pleth.secp256k1.P
        assert x != 0 or y != 0
        # The public key must be on the curve.
        _ = pleth.secp256k1.Pt(pleth.secp256k1.Fq(x), pleth.secp256k1.Fq(y))
        self.x = x
        self.y = y

    def __eq__(self, other) -> bool:
        return all([
            self.x == other.x,
            self.y == other.y,
        ])

    def __repr__(self) -> str:
        return json.dumps(self.json())

    def addr(self) -> bytearray:
        b = bytearray()
        b.extend(self.x.to_bytes(32))
        b.extend(self.y.to_bytes(32))
        return pleth.keccak.hash(b)[12:]

    def json(self) -> dict[str, str]:
        return {
            'x': f'{self.x:064x}',
            'y': f'{self.y:064x}'
        }

    def ec(self) -> pleth.secp256k1.Pt:
        return pleth.secp256k1.Pt(pleth.secp256k1.Fq(self.x), pleth.secp256k1.Fq(self.y))

    @classmethod
    def ec_decode(cls, data: pleth.secp256k1.Pt) -> PubKey:
        return PubKey(data.x.n, data.y.n)
