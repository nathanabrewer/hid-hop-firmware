# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Host interoperability: Yubico python-fido2 drives the HID-HOP authenticator.

No hardware. The FFI crate is built as a shared library with the host-sim
feature (RAM storage, deterministic RNG) and python-fido2 talks to it over
real CTAPHID reports, exactly as it would over USB: INIT, fragmentation,
keepalives while a request waits, and the button press or phone approval
simulated when the device asks for one.

    cargo rustc --manifest-path fido/Cargo.toml --release -p hidhop-fido-ffi \
        --features host-sim --crate-type cdylib
    /tmp/hidhop-fido-check/bin/python scripts/fido2_host_interop.py \
        fido/target/release/libhidhop_fido_ffi.dylib

Covers: GetInfo, setPIN, PIN-verified passkey registration and discovery
(GetNextAssertion), credProtect, hmac-secret round trip (cross-checked
against a hand-built request), credential management enumerate/update/
delete, phone verification (built-in UV), PIN lockout, selection and
reset. python-fido2 independently implements both PIN/UV protocols and
verifies every signature with the registered public key.
"""
import ctypes
import hashlib
import os
import sys
import uuid

from fido2.client import DefaultClientDataCollector, Fido2Client, UserInteraction
from fido2.ctap import CtapError
from fido2.ctap2 import ClientPin, CredentialManagement, Ctap2
from fido2.ctap2.extensions import CredProtectExtension, HmacSecretExtension
from fido2.ctap2.pin import PinProtocolV1, PinProtocolV2
from fido2.hid import CtapHidDevice
from fido2.hid.base import CtapHidConnection, HidDescriptor
from fido2.utils import websafe_decode
from fido2.webauthn import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialCreationOptions,
    PublicKeyCredentialDescriptor,
    PublicKeyCredentialParameters,
    PublicKeyCredentialRequestOptions,
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialType,
    PublicKeyCredentialUserEntity,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

PIN = "4321"
RP_ID = "example.com"
# What the simulation presents, as a release build does
# (fido/authenticator/src/aaguid.rs, docs/FIDO2.md).
HIDHOP_AAGUID = uuid.UUID("5af7c73c-9ae0-4ab3-a45e-fab21227ba3b").bytes
ERR = CtapError.ERR
PERM = ClientPin.PERMISSION


class Simulator:
    """The FFI library plus a simulated user (button and phone)."""

    def __init__(self, path):
        lib = ctypes.CDLL(path)
        sig = {
            "hidhop_fido_receive": ([ctypes.c_char_p, ctypes.c_uint32, ctypes.c_void_p], ctypes.c_size_t),
            "hidhop_fido_poll": ([ctypes.c_uint32, ctypes.c_void_p], ctypes.c_size_t),
            "hidhop_fido_touch": ([ctypes.c_void_p], ctypes.c_size_t),
            "hidhop_fido_uv_result": ([ctypes.c_bool, ctypes.c_void_p], ctypes.c_size_t),
            "hidhop_fido_waiting": ([], ctypes.c_bool),
            "hidhop_fido_waiting_for_uv": ([], ctypes.c_bool),
            "hidhop_fido_uv_prompt": ([ctypes.c_void_p, ctypes.c_size_t], ctypes.c_size_t),
            "hidhop_fido_set_uv_available": ([ctypes.c_bool], None),
            "hidhop_sim_boot": ([ctypes.c_char_p], ctypes.c_bool),
            "hidhop_sim_wipe": ([], None),
            "hidhop_sim_root_saves": ([], ctypes.c_uint32),
            "hidhop_sim_records": ([], ctypes.c_size_t),
        }
        for name, (args, res) in sig.items():
            fn = getattr(lib, name)
            fn.argtypes = args
            fn.restype = res
        self.lib = lib
        self.out = ctypes.create_string_buffer(18 * 64)
        self.queue = []
        self.now = 0
        self.press = True  # the user presses the button when asked
        self.phone = None  # None: no phone; True approves; False denies
        self.presses = 0
        self.prompts = []

    def boot(self, root=None):
        """Power-up: RAM state is lost, storage and roots persist."""
        assert self.lib.hidhop_sim_boot(root)
        self.now = 1
        self.queue.clear()
        self.lib.hidhop_fido_set_uv_available(self.phone is not None)

    def set_phone(self, behaviour):
        self.phone = behaviour
        self.lib.hidhop_fido_set_uv_available(behaviour is not None)

    def _collect(self, count):
        self.queue.extend(self.out.raw[i * 64 : (i + 1) * 64] for i in range(count))

    def write(self, packet):
        self._collect(self.lib.hidhop_fido_receive(packet, self.now, self.out))

    def read(self):
        while not self.queue:
            self.now += 100
            if self.lib.hidhop_fido_waiting_for_uv() and self.phone is not None:
                prompt = ctypes.create_string_buffer(64)
                n = self.lib.hidhop_fido_uv_prompt(prompt, 64)
                self.prompts.append(prompt.raw[:n].decode())
                self._collect(self.lib.hidhop_fido_uv_result(self.phone, self.out))
            elif self.lib.hidhop_fido_waiting() and self.press:
                self.presses += 1
                self._collect(self.lib.hidhop_fido_touch(self.out))
            else:
                self._collect(self.lib.hidhop_fido_poll(self.now, self.out))
            if self.now > 10_000_000:
                raise AssertionError("device never answered")
        return self.queue.pop(0)


class Connection(CtapHidConnection):
    def __init__(self, sim):
        self.sim = sim

    def write_packet(self, data):
        assert len(data) == 64
        self.sim.write(bytes(data))

    def read_packet(self):
        return self.sim.read()

    def close(self):
        pass


class Interaction(UserInteraction):
    def __init__(self, pin=PIN):
        self.pin = pin
        self.pin_requests = 0

    def request_pin(self, permissions, rp_id):
        self.pin_requests += 1
        return self.pin

    def request_uv(self, permissions, rp_id):
        return True


def connect(sim):
    descriptor = HidDescriptor("sim", 0x1209, 0x4848, 64, 64, "HID-HOP simulator", None)
    device = CtapHidDevice(descriptor, Connection(sim))
    return device, Ctap2(device, strict_cbor=True)


def client(device, interaction=None):
    return Fido2Client(
        device,
        DefaultClientDataCollector("https://" + RP_ID),
        interaction or Interaction(),
        [HmacSecretExtension(allow_hmac_secret=True), CredProtectExtension()],
    )


def creation(name, resident=True, extensions=None, uv="required"):
    return PublicKeyCredentialCreationOptions(
        rp=PublicKeyCredentialRpEntity(name="Example", id=RP_ID),
        user=PublicKeyCredentialUserEntity(name=name, id=name.encode(), display_name=name.title()),
        challenge=os.urandom(32),
        pub_key_cred_params=[PublicKeyCredentialParameters(type=PublicKeyCredentialType.PUBLIC_KEY, alg=-7)],
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED if resident else ResidentKeyRequirement.DISCOURAGED,
            user_verification=UserVerificationRequirement(uv),
        ),
        extensions=extensions,
    )


def request(allow=None, extensions=None, uv="required"):
    return PublicKeyCredentialRequestOptions(
        challenge=os.urandom(32),
        rp_id=RP_ID,
        allow_credentials=allow,
        user_verification=UserVerificationRequirement(uv),
        extensions=extensions,
    )


def expect(code, fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except CtapError as error:
        assert error.code == code, f"expected {code!r}, got {error.code!r}"
        return
    raise AssertionError(f"expected {code!r}, call succeeded")


def check(label):
    print(f"  ok  {label}")


def main(path):
    sim = Simulator(path)
    sim.lib.hidhop_sim_wipe()
    sim.boot(bytes(range(32)))
    device, ctap = connect(sim)

    info = ctap.info
    assert info.versions == ["FIDO_2_0", "FIDO_2_1"], info.versions
    assert set(info.extensions) == {"credProtect", "hmac-secret"}
    assert info.options["rk"] and info.options["up"] and info.options["credMgmt"]
    assert info.options["pinUvAuthToken"] and info.options["makeCredUvNotRqd"]
    assert info.options["clientPin"] is False and "uv" not in info.options
    assert info.pin_uv_protocols == [2, 1] and info.max_msg_size == 1024
    # No remaining-passkeys count: the store is shared by every key slot.
    assert info.remaining_disc_creds is None
    assert bytes(info.aaguid) == HIDHOP_AAGUID, info.aaguid
    check("GetInfo: FIDO_2_1, rk, credMgmt, clientPin unset, the HID-HOP AAGUID, strict canonical CBOR")

    ClientPin(ctap, PinProtocolV2()).set_pin(PIN)
    assert ctap.get_info().options["clientPin"] is True
    assert ClientPin(ctap).get_pin_retries()[0] == 8
    check("setPIN (protocol 2)")

    # Passkeys: PIN-verified, discoverable, newest first.
    fido = client(device)
    registered = {}
    for name in ["alice", "bob"]:
        result = fido.make_credential(creation(name, extensions={"hmacCreateSecret": True}))
        auth = result.response.attestation_object.auth_data
        assert auth.is_user_present() and auth.is_user_verified()
        assert auth.rp_id_hash == hashlib.sha256(RP_ID.encode()).digest()
        assert result.client_extension_results["hmacCreateSecret"] is True
        assert bytes(auth.credential_data.aaguid) == HIDHOP_AAGUID
        registered[name] = auth.credential_data
    protected = fido.make_credential(
        creation("carol", extensions={
            "credentialProtectionPolicy": "userVerificationRequired",
            "enforceCredentialProtectionPolicy": True,
        })
    ).response.attestation_object.auth_data
    assert protected.extensions == {"credProtect": 3}
    registered["carol"] = protected.credential_data
    check("makeCredential rk=true with PIN token: UP+UV, hmac-secret and credProtect outputs")

    selection = fido.get_assertion(request())
    assertions = selection.get_assertions()
    assert [a.user["name"] for a in assertions] == ["carol", "bob", "alice"]
    for index, a in enumerate(assertions):
        client_data = selection.get_response(index).response.client_data
        a.verify(client_data.hash, registered[a.user["name"]].public_key)
        assert a.auth_data.is_user_verified()
    check("getAssertion without allowList + getNextAssertion: 3 passkeys, signatures verified")

    # Without verification only level-1/2 credentials are discoverable, no names.
    cdh = os.urandom(32)
    silent = ctap.get_assertion(RP_ID, cdh)
    assert silent.number_of_credentials == 2 and silent.user == {"id": b"bob"}
    silent.verify(cdh, registered["bob"].public_key)
    assert not silent.auth_data.is_user_verified()
    check("credProtect=3 hidden without UV; user names withheld without UV")

    # hmac-secret: stable outputs, matching a hand-built request.
    salt = os.urandom(32)
    allow = [PublicKeyCredentialDescriptor(type=PublicKeyCredentialType.PUBLIC_KEY,
                                           id=registered["alice"].credential_id)]
    outputs = []
    for _ in range(2):
        got = fido.get_assertion(request(allow, {"hmacGetSecret": {"salt1": salt}}))
        output = got.get_response(0).client_extension_results["hmacGetSecret"]["output1"]
        outputs.append(websafe_decode(output))
    assert outputs[0] == outputs[1] and len(outputs[0]) == 32
    for protocol in (PinProtocolV1(), PinProtocolV2()):
        pin = ClientPin(ctap, protocol)
        token = pin.get_pin_token(PIN, PERM.GET_ASSERTION, RP_ID)
        key_agreement, shared = pin._get_shared_secret()
        salt_enc = protocol.encrypt(shared, salt)
        ext = {"hmac-secret": {1: key_agreement, 2: salt_enc,
                               3: protocol.authenticate(shared, salt_enc), 4: protocol.VERSION}}
        cdh = os.urandom(32)
        manual = ctap.get_assertion(
            RP_ID, cdh, [{"type": "public-key", "id": registered["alice"].credential_id}], ext,
            pin_uv_param=protocol.authenticate(token, cdh), pin_uv_protocol=protocol.VERSION)
        manual.verify(cdh, registered["alice"].public_key)
        decrypted = protocol.decrypt(shared, manual.auth_data.extensions["hmac-secret"])
        assert decrypted == outputs[0], f"protocol {protocol.VERSION}"
    check("hmac-secret round trip, both PIN protocols agree with the client extension")

    # Credential management.
    for protocol in (PinProtocolV2(), PinProtocolV1()):
        token = ClientPin(ctap, protocol).get_pin_token(PIN, PERM.CREDENTIAL_MGMT)
        cm = CredentialManagement(ctap, protocol, token)
        meta = cm.get_metadata()
        assert meta[1] == 3 and meta[2] == 29
        rps = cm.enumerate_rps()
        assert [rp[3]["id"] for rp in rps] == [RP_ID]
        creds = cm.enumerate_creds(hashlib.sha256(RP_ID.encode()).digest())
        assert sorted(c[6]["name"] for c in creds) == ["alice", "bob", "carol"]
        assert {c[6]["name"]: c[10] for c in creds}["carol"] == 3
    bob = {"type": "public-key", "id": registered["bob"].credential_id}
    cm.update_user_info(bob, {"id": b"bob", "name": "robert", "displayName": "Robert"})
    alice = {"type": "public-key", "id": registered["alice"].credential_id}
    cm.delete_cred(alice)
    names = sorted(c[6]["name"] for c in cm.enumerate_creds(hashlib.sha256(RP_ID.encode()).digest()))
    assert names == ["carol", "robert"]
    expect(ERR.NO_CREDENTIALS, ctap.get_assertion, RP_ID, os.urandom(32), [alice])
    assert sim.lib.hidhop_sim_records() == 3  # PIN + two passkeys
    check("credentialManagement: metadata, enumerate RPs/creds, update user, delete")

    # Built-in UV: a paired phone approves instead of a PIN prompt.
    sim.set_phone(True)
    assert ctap.get_info().options["uv"] is True
    interaction = Interaction()
    result = client(device, interaction).make_credential(creation("dave"))
    auth = result.response.attestation_object.auth_data
    assert auth.is_user_verified() and auth.is_user_present()
    assert interaction.pin_requests == 0 and sim.prompts[-1] == RP_ID
    presses = sim.presses
    token = ClientPin(ctap).get_uv_token(PERM.GET_ASSERTION, RP_ID)
    assert sim.presses == presses, "a UV token needs no button press"
    sim.set_phone(False)
    expect(ERR.UV_INVALID, ClientPin(ctap).get_uv_token, PERM.GET_ASSERTION, RP_ID)
    assert ClientPin(ctap).get_uv_retries() == 7
    sim.set_phone(None)
    assert "uv" not in ctap.get_info().options
    fido = client(device)
    names = [a.user["name"] for a in fido.get_assertion(request()).get_assertions()]
    assert names == ["dave", "carol", "robert"]
    check("phone verification: uv option, UV token, denial, PIN fallback when the phone is gone")

    # Non-discoverable credential; silent probe needs no press.
    result = client(device).make_credential(creation("erin", resident=False, uv="discouraged"))
    erin = result.response.attestation_object.auth_data.credential_data
    assert not result.response.attestation_object.auth_data.is_user_verified()
    presses = sim.presses
    cdh = os.urandom(32)
    probe = ctap.get_assertion(RP_ID, cdh, [{"type": "public-key", "id": erin.credential_id}],
                               options={"up": False})
    probe.verify(cdh, erin.public_key)
    assert sim.presses == presses and not probe.auth_data.is_user_present()
    check("non-discoverable credential without UV (makeCredUvNotRqd); silent probe")

    # PIN lockout needs a power cycle after three wrong PINs.
    for code in (ERR.PIN_INVALID, ERR.PIN_INVALID, ERR.PIN_AUTH_BLOCKED, ERR.PIN_AUTH_BLOCKED):
        expect(code, ClientPin(ctap).get_pin_token, "0000")
    assert ClientPin(ctap).get_pin_retries() == (5, True)
    sim.boot()
    device, ctap = connect(sim)
    assert ClientPin(ctap).get_pin_retries() == (5, False)
    ClientPin(ctap).get_pin_token(PIN)
    assert ClientPin(ctap).get_pin_retries()[0] == 8
    check("3 wrong PINs: PIN_AUTH_BLOCKED until power cycle; retries persisted")

    # Selection and reset.
    ctap.selection()
    sim.now = 12_000
    expect(ERR.NOT_ALLOWED, ctap.reset)
    sim.boot()
    device, ctap = connect(sim)
    saves = sim.lib.hidhop_sim_root_saves()
    ctap.reset()
    assert sim.lib.hidhop_sim_root_saves() == saves + 1
    assert sim.lib.hidhop_sim_records() == 0
    info = ctap.get_info()
    assert info.options["clientPin"] is False and info.remaining_disc_creds is None
    expect(ERR.NO_CREDENTIALS, ctap.get_assertion, RP_ID, os.urandom(32),
           [{"type": "public-key", "id": erin.credential_id}], options={"up": False})
    expect(ERR.NO_CREDENTIALS, ctap.get_assertion, RP_ID, os.urandom(32))
    check("selection; reset refused after 10 s, then wipes PIN, passkeys and rotates the root")

    print("python-fido2 host interop: PASS")


if __name__ == "__main__":
    main(sys.argv[1])
