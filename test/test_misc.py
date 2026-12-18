import pleth


def test_text_hash():
    text = pleth.misc.Text('Hello Joe')
    assert text.hash().hex() == 'a080337ae51c4e064c189e113edd0ba391df9206e2f49db658bb32cf2911730b'


def test_text_sign():
    prikey = pleth.secp256k1_key.PriKey(1)
    pubkey = prikey.pubkey()
    text = pleth.misc.Text('Hello Joe')
    assert text.pubkey(text.sign(prikey)) == pubkey
