#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Checks a signature made by the secure element, on the host.

    se_verify.py challenge <pubkey 128 hex> <serial 18 hex> <slot> <challenge 64 hex> <signature 128 hex>
        A signature from {"cmd":"se_challenge",...} or CMD_SE_CHALLENGE. The
        digest is rebuilt here as docs/SECURE-ELEMENT-BLE.md defines it:
        SHA-256("HID-HOP SE challenge v1" || serial || slot || challenge).

    se_verify.py digest <pubkey 128 hex> <digest 64 hex> <r 64 hex> <s 64 hex>
        A signature from the provisioning image's se_prov_sign_test, which
        signs the 32 bytes given.

    se_verify.py --self-test
        Verifies a published P-256 vector and rejects altered copies of it.

The public key is X then Y and the signature r then s, 32 bytes each,
big-endian, as the element returns them. The digest is verified as it stands
(it is not hashed again). The element does not promise a "low s" value and
none is required here. Needs the Python package "cryptography".

Exit status 0 means the signature verified.
"""
import hashlib
import sys

PREFIX = b"HID-HOP SE challenge v1"


def verify(pubkey, digest, signature):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    if len(pubkey) != 64 or len(digest) != 32 or len(signature) != 64:
        raise SystemExit("lengths: public key 64, digest 32, signature 64 bytes")
    try:
        key = ec.EllipticCurvePublicNumbers(
            int.from_bytes(pubkey[:32], "big"), int.from_bytes(pubkey[32:], "big"),
            ec.SECP256R1()).public_key()
    except ValueError:
        return False  # not a point on the curve
    der = utils.encode_dss_signature(
        int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    try:
        key.verify(der, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    except InvalidSignature:
        return False
    return True


def challenge_digest(serial, slot, challenge):
    if len(serial) != 9 or len(challenge) != 32 or not 0 <= slot <= 15:
        raise SystemExit("lengths: serial 9 bytes, challenge 32 bytes, slot 0..15")
    return hashlib.sha256(PREFIX + serial + bytes([slot]) + challenge).digest()


def self_test():
    # RFC 6979, appendix A.2.5: curve P-256, SHA-256, message "sample".
    pubkey = bytes.fromhex(
        "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"
        "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299")
    signature = bytes.fromhex(
        "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"
        "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8")
    digest = hashlib.sha256(b"sample").digest()
    assert verify(pubkey, digest, signature), "the published vector must verify"
    for position in (0, 31, 32, 63):
        bad = bytearray(signature)
        bad[position] ^= 0x01
        assert not verify(pubkey, digest, bytes(bad)), "an altered signature must fail"
    bad = bytearray(digest)
    bad[0] ^= 0x80
    assert not verify(pubkey, bytes(bad), signature), "an altered digest must fail"
    bad = bytearray(pubkey)
    bad[63] ^= 0x01
    assert not verify(bytes(bad), digest, signature), "an altered key must fail"

    # The challenge construction, end to end, with a key made here: sign the
    # digest of the document's first vector and verify it the same way a
    # signature from the element is verified.
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    serial = bytes.fromhex("0123a1b2c3d4e5f6ee")
    challenge = bytes(range(32))
    digest = challenge_digest(serial, 0, challenge)
    assert digest.hex() == "97e923497d54faabc60c7ee7bf164618a1594d2c4036c74e12941fb0fa58fca9"
    private = ec.generate_private_key(ec.SECP256R1())
    numbers = private.public_key().public_numbers()
    pubkey = numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")
    r, s = utils.decode_dss_signature(
        private.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256()))))
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    assert verify(pubkey, digest, signature)
    assert not verify(pubkey, challenge_digest(serial, 1, challenge), signature)
    assert not verify(pubkey, challenge_digest(serial, 0, bytes(32)), signature)
    # The raw challenge is not what is signed.
    assert not verify(pubkey, challenge, signature)
    print("se_verify self-test: RFC 6979 A.2.5 vector verified, altered copies rejected")


def main(argv):
    if len(argv) == 2 and argv[1] == "--self-test":
        self_test()
        return 0
    if len(argv) == 7 and argv[1] == "challenge":
        digest = challenge_digest(bytes.fromhex(argv[3]), int(argv[4]), bytes.fromhex(argv[5]))
        ok = verify(bytes.fromhex(argv[2]), digest, bytes.fromhex(argv[6]))
        print("digest", digest.hex())
    elif len(argv) == 6 and argv[1] == "digest":
        ok = verify(bytes.fromhex(argv[2]), bytes.fromhex(argv[3]),
                    bytes.fromhex(argv[4]) + bytes.fromhex(argv[5]))
    else:
        raise SystemExit(__doc__)
    print("VERIFIED" if ok else "NOT VERIFIED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
