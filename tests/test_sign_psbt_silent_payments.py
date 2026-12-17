"""BIP-376 inputs spent through the default BIP-86 wallet's SIGN_PSBT flow."""

import json
import time
from hashlib import sha256
from urllib.request import urlopen

import pytest
from bip32 import BIP32
from ledger_bitcoin import PartialSignature, WalletPolicy
from ledger_bitcoin.client_command import YieldCommand
from ledger_bitcoin.key import H_, KeyOriginInfo
from ledger_bitcoin.psbt import PSBT, PartiallySignedInput, PartiallySignedOutput
from ledger_bitcoin.tx import COutPoint, CTransaction, CTxIn, CTxOut
from ragger.error import ExceptionRAPDU
from ragger.navigator import NavInsID
from ragger_bitcoin import Instructions

from test_utils import bip0327, bip0340, hash160, txmaker
from test_utils.bip0322 import build_bip322_psbt
from test_utils.taproot import taproot_output_script
from test_utils.taproot_sighash import SIGHASH_ALL, SIGHASH_ANYONECANPAY, SIGHASH_NONE, TaprootSignatureHash
from .conftest import toggle_nonstandard_sighash_setting
from .instructions import register_wallet_instruction_approve, sign_psbt_instruction_approve


# The assertions on what is displayed read the text of the screens from Speculos.
pytestmark = pytest.mark.use_on_backend("speculos")

SP_TWEAK = b"\x20"
SW_INCORRECT_DATA, SW_DENY = 0x6A80, 0x6985
SW_SECURITY_STATUS_NOT_SATISFIED = 0x6982
EC_SIGN_PSBT_MISSING_WITNESSUTXO_FOR_SEGWIT = 0x0007
EC_SIGN_PSBT_NONDEFAULT_SIGHASH_NOT_ALLOWED = 0x000D
EC_SIGN_PSBT_BIP322_EXTERNAL_INPUTS = 0x0015
EC_SIGN_PSBT_MISMATCHING_REDEEM_SCRIPT = 0x000B
EC_SIGN_PSBT_INVALID_SP_TWEAK = 0x0018


@pytest.fixture
def root(speculos_globals):
    return BIP32.from_seed(speculos_globals.seed, network="test")


def policy(root, account=0, purpose=86, name=""):
    path = f"{purpose}'/1'/{account}'"
    key_info = f"[{hash160(root.pubkey)[:4].hex()}/{path}]{root.get_xpub_from_path('m/' + path)}"
    return WalletPolicy(name, "tr(@0/**)" if purpose == 86 else "wpkh(@0/**)", [key_info])


def bip86_input(wallet):
    inp = PartiallySignedInput(2)
    txmaker.fill_inout(wallet, inp, is_change=False, address_index=3)
    inp.witness_utxo = CTxOut(200_000, taproot_output_script(inp.tap_internal_key, None))
    return inp


def spend_key(root, account):
    # BIP-352 adds to the full point, not its even-y BIP-340 lift.
    return bip0327.cpoint(root.get_pubkey_from_path(f"m/352'/1'/{account}'/0'/0"))


def silent_input(root, account=0, index=0, tweak=None):
    if tweak is None:
        # Use the scan pubkey as a fixed shared point for the test sender.
        shared = root.get_pubkey_from_path(f"m/352'/1'/{account}'/1'/0")
        digest = bip0340.tagged_hash("BIP0352/SharedSecret", shared + index.to_bytes(4, "big"))
        tweak = int.from_bytes(digest, "big")
    output = bip0340.point_add(spend_key(root, account), bip0340.point_mul(bip0340.G, tweak))
    inp = PartiallySignedInput(2)
    inp.witness_utxo = CTxOut(300_000 + index, b"\x51\x20" + bip0340.bytes_from_point(output))
    inp.unknown[SP_TWEAK] = bip0340.bytes_from_int(tweak)
    return inp, output[1] % 2


def add_spend_derivation(inp, root, account):
    # PSBT_IN_SP_SPEND_BIP32_DERIVATION, which the device ignores.
    path = [H_(352), H_(1), H_(account), H_(0), 0]
    origin = KeyOriginInfo(hash160(root.pubkey)[:4], path)
    inp.unknown[b"\x1f" + root.get_pubkey_from_path(path)] = origin.serialize()


def build_psbt(*inputs, change_wallet=None):
    psbt = PSBT()
    psbt.version, psbt.tx_version, psbt.fallback_locktime = 2, 2, 0
    psbt.inputs = list(inputs)
    for i, inp in enumerate(inputs):
        inp.prev_txid = sha256(b"BIP-376 funding" + bytes([i])).digest()
        inp.prev_out = i
        inp.sequence = 0xFFFFFFFD - i
    recipient = PartiallySignedOutput(2)
    recipient.script = b"\x00\x14" + bytes(range(20))
    recipient.amount = sum(inp.witness_utxo.nValue for inp in inputs) - 1_000
    psbt.outputs = [recipient]
    if change_wallet is not None:
        change = PartiallySignedOutput(2)
        txmaker.fill_inout(change_wallet, change, is_change=True, address_index=5)
        change.script = taproot_output_script(change.tap_internal_key, None)
        change.amount = 149_000
        recipient.amount -= change.amount
        psbt.outputs.append(change)
    return psbt


def displayed_text(backend):
    # All the text shown so far, from the REST API of Speculos. The screens are not compared with
    # snapshots, as they are not specific to silent payments; whitespace is dropped, as the line
    # wraps depend on the device.
    with urlopen(f"{backend.url}/events", timeout=5) as response:
        events = json.load(response)["events"]
    return "".join("".join(event["text"].split()) for event in events)


@pytest.fixture
def approve(client, navigator, firmware, test_name, backend):
    def check(psbt, wallet, expected, *, wallet_hmac=None, **flags):
        external = len(expected) < len(psbt.inputs)
        instructions = sign_psbt_instruction_approve(firmware, save_screenshot=False,
                                                     has_external_inputs=external, **flags)
        result = client.sign_psbt(psbt, wallet, wallet_hmac, navigator,
                                  instructions=instructions, testname=test_name)
        assert sorted(i for i, _ in result) == expected
        tx = psbt.get_unsigned_tx()
        prevouts = [inp.witness_utxo for inp in psbt.inputs]
        for i, sig in result:
            assert isinstance(sig, PartialSignature) and sig.tapleaf_hash is None
            sighash = psbt.inputs[i].sighash or 0
            assert len(sig.signature) == (65 if sighash else 64)
            assert sig.signature[64:] == (bytes([sighash]) if sighash else b"")
            # The prevout, never the signer's response, supplies the verification key.
            key = prevouts[i].scriptPubKey[2:]
            assert sig.pubkey == key
            digest = TaprootSignatureHash(tx, prevouts, sighash, i)
            assert bip0340.schnorr_verify(digest, key, sig.signature[:64])
        text = displayed_text(backend)
        warning = ("Thereareexternalinputs" if firmware.name.startswith("nano")
                   else "Thistransactionhasexternalinputs")
        assert (warning in text) == external
        return text

    return check


@pytest.fixture
def no_yield(monkeypatch):
    # sign_psbt discards its interpreter (including prior yields) on error.
    def unexpected_yield(self, request):
        pytest.fail("device sent YIELD before rejecting the transaction")

    monkeypatch.setattr(YieldCommand, "execute", unexpected_yield)


@pytest.fixture
def reject(client, backend, no_yield, monkeypatch):
    # No button presses. Bound the wait in case a regression opens a review.
    exchange = client._apdu_exchange
    monkeypatch.setattr(client, "_apdu_exchange", lambda apdu: exchange(apdu, tick_timeout=100))

    def check(psbt, wallet, data=b"", *, status=SW_INCORRECT_DATA):
        with pytest.raises(ExceptionRAPDU) as exc:
            client.sign_psbt(psbt, wallet, None)
        assert (exc.value.status, exc.value.data) == (status, data)
        text = displayed_text(backend).lower()
        assert not any(prompt in text for prompt in ("review", "signtransaction", "continueanyway"))

    return check


def test_sp_verified_change(root, approve):
    wallet = policy(root)
    inp, _ = silent_input(root)
    text = approve(build_psbt(inp, change_wallet=wallet), wallet, [0])
    assert "0.0015TEST" in text
    assert "0.00149TEST" not in text


def test_sp_amounts(root, approve, firmware):
    wallet = policy(root)
    inp, _ = silent_input(root)
    foreign = PartiallySignedInput(2)
    foreign.witness_utxo = CTxOut(70_000, b"\x00\x14" + b"\x42" * 20)
    text = approve(build_psbt(inp, foreign, change_wallet=wallet), wallet, [0])
    label = "Externalamounts" if firmware.name.startswith("nano") else "Externalinputsamount"
    assert label + "0.0007TEST" in text
    # We spend 300,000 - 149,000 change, distinct from the 220,000 recipient amount.
    assert "Youspend0.00151TEST" in text
    assert "0.0022TEST" in text


def test_sp_ten_inputs(root, approve):
    # Cross the byte boundary between inputs 7 and 8 with no policy input.
    inputs = [silent_input(root, index=i)[0] for i in range(10)]
    approve(build_psbt(*inputs), policy(root), list(range(10)))


MIXED_ACCOUNTS = (1, 6)


@pytest.mark.parametrize("account", MIXED_ACCOUNTS)
def test_sp_mixed(root, approve, account):
    assert {spend_key(root, a)[1] % 2 for a in MIXED_ACCOUNTS} == {0, 1}
    wallet = policy(root, account)
    inputs = [bip86_input(wallet)]
    # The policy match takes precedence: even a malformed tweak must be ignored.
    inputs[0].unknown[SP_TWEAK] = b"junk"
    parities = set()
    for index, sighash in enumerate((None, 0, 1)):
        inp, parity = silent_input(root, account, index)
        parities.add(parity)
        inp.sighash = sighash
        inputs.append(inp)
    assert parities == {0, 1}
    # Even a genuine derivation of the spend key of another account must not select that key.
    add_spend_derivation(inputs[2], root, account + 1)
    approve(build_psbt(*inputs), wallet, [0, 1, 2, 3])


# (tweak used to construct the prevout, tweak advertised in the PSBT). For the
# range cases, accepting zero or reducing modulo n would match the prevout.
BAD_TWEAKS = {
    "mismatch": (1, 2),
    "zero": (0, 0),
    "order": (0, bip0340.n),
    "order-plus-one": (1, bip0340.n + 1),
}


def external_input(root, case):
    if case in BAD_TWEAKS:
        actual, claimed = BAD_TWEAKS[case]
        inp, _ = silent_input(root, tweak=actual)
        inp.unknown[SP_TWEAK] = bip0340.bytes_from_int(claimed)
        return inp
    inp, _ = silent_input(root, account=1 if case == "other-account" else 0)
    if case == "other-account":
        # A valid output of another account stays external, even with its genuine derivation.
        add_spend_derivation(inp, root, 1)
    elif case == "key-data":
        inp.unknown[b"\x20\x00"] = inp.unknown.pop(SP_TWEAK)
    elif case == "not-p2tr":
        inp.witness_utxo.scriptPubKey = b"\x00\x20" + inp.witness_utxo.scriptPubKey[2:]
    return inp


@pytest.mark.parametrize("case", [*BAD_TWEAKS, "key-data", "not-p2tr", "other-account", "bip84"])
def test_sp_no_internal_input(root, reject, case):
    wallet = policy(root, purpose=84 if case == "bip84" else 86)
    reject(build_psbt(external_input(root, case)), wallet)


# Next to a signable input, "not recognized" (an external input: a warning, and no signature) is
# told apart from "malformed" (the whole request fails).
@pytest.mark.parametrize("case", [*BAD_TWEAKS, "key-data", "not-p2tr", "other-account"])
def test_sp_external_input(root, approve, case):
    wallet = policy(root)
    psbt = build_psbt(external_input(root, case), bip86_input(wallet))
    approve(psbt, wallet, [1])


def test_sp_registered_policy(root, approve, client, navigator, firmware, test_name):
    wallet = policy(root, name="SP test")
    instructions = register_wallet_instruction_approve(firmware, save_screenshot=False)
    wallet_id, wallet_hmac = client.register_wallet(wallet, navigator, instructions=instructions,
                                                     testname=test_name)
    assert wallet_id == wallet.id
    inp, _ = silent_input(root)
    approve(build_psbt(inp, bip86_input(wallet)), wallet, [1], wallet_hmac=wallet_hmac)


def test_sp_bip322_proof_of_funds(root, reject):
    wallet = policy(root)
    psbt = build_bip322_psbt(wallet, b"I control these coins")
    inp, _ = silent_input(root)
    psbt.tx.vin.append(CTxIn(COutPoint(12345, 0), nSequence=0))
    psbt.inputs.append(inp)
    psbt.convert_to_v2()
    reject(psbt, wallet, EC_SIGN_PSBT_BIP322_EXTERNAL_INPUTS.to_bytes(2, "big"))


@pytest.mark.parametrize("size", [31, 33])
def test_sp_malformed_tweak(root, reject, size):
    # A signable first input distinguishes malformed data from mere non-recognition.
    wallet = policy(root)
    inp, _ = silent_input(root)
    inp.unknown[SP_TWEAK] = (inp.unknown[SP_TWEAK] + b"\x00")[:size]
    reject(build_psbt(bip86_input(wallet), inp), wallet,
           EC_SIGN_PSBT_INVALID_SP_TWEAK.to_bytes(2, "big"))


def test_sp_redeem_script(root, reject):
    wallet = policy(root)
    inp, _ = silent_input(root)
    inp.redeem_script = b"\x51"
    reject(build_psbt(bip86_input(wallet), inp), wallet,
           EC_SIGN_PSBT_MISMATCHING_REDEEM_SCRIPT.to_bytes(2, "big"))


def test_sp_missing_witness_utxo(root, reject):
    inp, _ = silent_input(root)
    psbt = build_psbt(inp)
    prev = CTransaction()
    prev.vin = [CTxIn(COutPoint(1, 0), nSequence=0xFFFFFFFF)]
    prev.vout = [inp.witness_utxo]
    prev.rehash()
    inp.prev_txid, inp.prev_out = prev.hash, 0
    inp.non_witness_utxo, inp.witness_utxo = prev, None
    reject(psbt, policy(root), EC_SIGN_PSBT_MISSING_WITNESSUTXO_FOR_SEGWIT.to_bytes(2, "big"))


def test_sp_sighash_none_disabled(root, reject, backend, firmware):
    inp, _ = silent_input(root)
    inp.sighash = SIGHASH_NONE
    reject(build_psbt(inp), policy(root), status=SW_SECURITY_STATUS_NOT_SATISFIED,
           data=EC_SIGN_PSBT_NONDEFAULT_SIGHASH_NOT_ALLOWED.to_bytes(2, "big"))
    notice = ("Non-standardsighashdisabledinsettings" if firmware.name.startswith("nano")
              else "Non-standardsigningrulesaredisabledinsettings")
    # The notice is not blocking: it can be displayed after the error is returned.
    deadline = time.monotonic() + 10
    while notice not in displayed_text(backend):
        assert time.monotonic() < deadline, "the notice was not displayed"
        time.sleep(0.2)


@pytest.mark.parametrize("sighash", [SIGHASH_NONE, SIGHASH_ALL | SIGHASH_ANYONECANPAY],
                         ids=["none", "all-anyonecanpay"])
def test_sp_sighash_enabled(root, approve, navigator, firmware, sighash):
    toggle_nonstandard_sighash_setting(navigator, firmware)
    inp, _ = silent_input(root)
    inp.sighash = sighash
    approve(build_psbt(inp), policy(root), [0], has_sighashwarning=True,
            amounts_unavailable=sighash == SIGHASH_NONE)


def test_sp_user_reject(root, client, navigator, firmware, test_name, backend, no_yield):
    inp, _ = silent_input(root)
    instructions = Instructions(firmware)
    if firmware.name.startswith("nano"):
        instructions.new_request("Reject transaction", save_screenshot=False)
    else:
        tap = NavInsID.USE_CASE_REVIEW_TAP
        instructions.new_request("Review", tap, NavInsID.USE_CASE_REVIEW_REJECT, save_screenshot=False)
        instructions.same_request("Reject", tap, NavInsID.USE_CASE_CHOICE_CONFIRM, save_screenshot=False)
    with pytest.raises(ExceptionRAPDU) as exc:
        client.sign_psbt(build_psbt(inp), policy(root), None, navigator,
                         instructions=instructions, testname=test_name)
    assert (exc.value.status, exc.value.data) == (SW_DENY, b"")
    assert "Review" in displayed_text(backend)
