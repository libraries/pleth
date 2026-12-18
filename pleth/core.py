import json

import pleth.config
import pleth.secp256k1_ecdsa
import pleth.keccak
import pleth.rlp
import pleth.secp256k1
import pleth.secp256k1_key


def hash(data: bytearray) -> bytearray:
    return pleth.keccak.hash(data)


class TxLegacy:
    def __init__(
        self,
        nonce: int,
        gas_price: int,
        gas: int,
        to: bytearray | None,
        value: int,
        data: bytearray,
    ) -> None:
        assert isinstance(data, bytearray)
        self.nonce = nonce
        self.gas_price = gas_price
        self.gas = gas
        # None means contract creation.
        self.to = to
        self.value = value
        self.data = data
        # Signature values.
        self.v = 0
        self.r = 0
        self.s = 0

    def __eq__(self, other) -> bool:
        return self.hash() == other.hash()

    def __repr__(self) -> str:
        return json.dumps(self.json())

    def envelope(self) -> bytearray:
        return pleth.rlp.encode([
            self.nonce,
            self.gas_price,
            self.gas,
            self.to if self.to else bytearray(),
            self.value,
            self.data,
            self.v,
            self.r,
            self.s,
        ])

    def hash(self) -> bytearray:
        return hash(self.envelope())

    def json(self) -> dict:
        return {
            'nonce': self.nonce,
            'gas_price': self.gas_price,
            'gas': self.gas,
            'to': self.to.hex() if self.to else None,
            'value': self.value,
            'data': self.data.hex(),
            'v': self.v,
            'r': self.r,
            's': self.s,
        }

    def sign(self, prikey: pleth.secp256k1_key.PriKey) -> None:
        # EIP-155: https://github.com/ethereum/EIPs/blob/master/EIPS/eip-155.md
        sign = prikey.sign(hash(pleth.rlp.encode([
            self.nonce,
            self.gas_price,
            self.gas,
            self.to if self.to else bytearray(),
            self.value,
            self.data,
            pleth.config.current.chain_id,
            0,
            0,
        ])))
        self.r = int.from_bytes(sign[0x00:0x20])
        self.s = int.from_bytes(sign[0x20:0x40])
        self.v = sign[0x40] + 35 + pleth.config.current.chain_id * 2


class TxAccessList:
    # TxAccessList is the data of EIP-2930 access list transactions.
    # See https://eips.ethereum.org/EIPS/eip-2930.
    def __init__(
        self,
        nonce: int,
        gas_price: int,
        gas: int,
        to: bytearray | None,
        value: int,
        data: bytearray,
    ) -> None:
        assert isinstance(data, bytearray)
        self.chain_id = pleth.config.current.chain_id
        self.nonce = nonce
        self.gas_price = gas_price
        self.gas = gas
        self.to = to
        self.value = value
        self.data = data
        self.access_list = []
        self.v = 0
        self.r = 0
        self.s = 0

    def __eq__(self, other) -> bool:
        return self.hash() == other.hash()

    def __repr__(self) -> str:
        return json.dumps(self.json())

    def envelope(self) -> bytearray:
        return bytearray([0x01]) + pleth.rlp.encode([
            self.chain_id,
            self.nonce,
            self.gas_price,
            self.gas,
            self.to if self.to else bytearray(),
            self.value,
            self.data,
            self.access_list,
            self.v,
            self.r,
            self.s,
        ])

    def hash(self) -> bytearray:
        return hash(self.envelope())

    def json(self) -> dict:
        return {
            'chain_id': self.chain_id,
            'nonce': self.nonce,
            'gas_price': self.gas_price,
            'gas': self.gas,
            'to': self.to.hex() if self.to else None,
            'value': self.value,
            'data': self.data.hex(),
            'access_list': [[e[0].hex(), [f.hex() for f in e[1]]] for e in self.access_list],
            'v': self.v,
            'r': self.r,
            's': self.s,
        }

    def sign(self, prikey: pleth.secp256k1_key.PriKey) -> None:
        sign = prikey.sign(hash(bytearray([0x01]) + pleth.rlp.encode([
            self.chain_id,
            self.nonce,
            self.gas_price,
            self.gas,
            self.to if self.to else bytearray(),
            self.value,
            self.data,
            self.access_list,
        ])))
        self.r = int.from_bytes(sign[0x00:0x20])
        self.s = int.from_bytes(sign[0x20:0x40])
        # TxAccessList are defined to use 0 and 1 as their recovery.
        # Why EIP-2930 access list tx use unprotected Homestead signature scheme?
        # See also: https://github.com/ethereum/go-ethereum/issues/24421.
        self.v = sign[0x40]


class TxDynamicFee:
    # TxDynamicFee represents an EIP-1559 transaction.
    # See https://github.com/ethereum/EIPs/blob/master/EIPS/eip-1559.md.
    def __init__(
        self,
        nonce: int,
        gas_tip_cap: int,  # a.k.a. max_priority_fee_per_gas
        gas_fee_cap: int,  # a.k.a. max_fee_per_gas
        gas: int,
        to: bytearray | None,
        value: int,
        data: bytearray,
    ) -> None:
        assert isinstance(data, bytearray)
        self.chain_id = pleth.config.current.chain_id
        self.nonce = nonce
        self.gas_tip_cap = gas_tip_cap
        self.gas_fee_cap = gas_fee_cap
        self.gas = gas
        self.to = to
        self.value = value
        self.data = data
        self.access_list = []
        self.v = 0
        self.r = 0
        self.s = 0

    def __eq__(self, other) -> bool:
        return self.hash() == other.hash()

    def __repr__(self) -> str:
        return json.dumps(self.json())

    def envelope(self) -> bytearray:
        return bytearray([0x02]) + pleth.rlp.encode([
            self.chain_id,
            self.nonce,
            self.gas_tip_cap,
            self.gas_fee_cap,
            self.gas,
            self.to if self.to else bytearray(),
            self.value,
            self.data,
            self.access_list,
            self.v,
            self.r,
            self.s,
        ])

    def hash(self) -> bytearray:
        return hash(self.envelope())

    def json(self) -> dict:
        return {
            'chain_id': self.chain_id,
            'nonce': self.nonce,
            'gas_tip_cap': self.gas_tip_cap,
            'gas_fee_cap': self.gas_fee_cap,
            'gas': self.gas,
            'to': self.to.hex() if self.to else None,
            'value': self.value,
            'data': self.data.hex(),
            'access_list': [[e[0].hex(), [f.hex() for f in e[1]]] for e in self.access_list],
            'v': self.v,
            'r': self.r,
            's': self.s,
        }

    def sign(self, prikey: pleth.secp256k1_key.PriKey) -> None:
        sign = prikey.sign(hash(bytearray([0x02]) + pleth.rlp.encode([
            self.chain_id,
            self.nonce,
            self.gas_tip_cap,
            self.gas_fee_cap,
            self.gas,
            self.to if self.to else bytearray(),
            self.value,
            self.data,
            self.access_list,
        ])))
        self.r = int.from_bytes(sign[0x00:0x20])
        self.s = int.from_bytes(sign[0x20:0x40])
        self.v = sign[0x40]


class Text:
    def __init__(self, data: str) -> None:
        self.data = data

    def hash(self) -> bytearray:
        # TextHash is a helper function that calculates a hash for the given message that can be safely used to
        # calculate a signature from. The hash is calculated as
        # keccak256("\x19Ethereum Signed Message:\n"${message length}${message}).
        # Note that message length is a string representation of the length.
        # See https://pkg.go.dev/github.com/ethereum/go-ethereum@v1.14.7/accounts#TextHash
        data = '\x19Ethereum Signed Message:\n'
        data += str(len(self.data))
        data += self.data
        return hash(bytearray(data.encode()))

    def pubkey(self, sig: bytearray) -> pleth.secp256k1_key.PubKey:
        m = pleth.secp256k1.Fr(int.from_bytes(self.hash()))
        r = pleth.secp256k1.Fr(int.from_bytes(sig[0x00:0x20]))
        s = pleth.secp256k1.Fr(int.from_bytes(sig[0x20:0x40]))
        v = (sig[0x40] - 27) % 4
        return pleth.secp256k1_key.PubKey.ec_decode(pleth.secp256k1_ecdsa.pubkey(m, r, s, v))

    def sign(self, prikey: pleth.secp256k1_key.PriKey) -> bytearray:
        # Presents a plain text signature challenge to the user and returns the signed response.
        sig = prikey.sign(self.hash())
        sig[0x40] += 27
        return sig
