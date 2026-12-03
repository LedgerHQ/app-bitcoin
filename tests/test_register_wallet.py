from ledger_bitcoin import AddressType, MultisigWallet, WalletPolicy
from ledger_bitcoin.exception.errors import IncorrectDataError, NotSupportedError
from ledger_bitcoin.exception.device_exception import DeviceException
from ledger_bitcoin.exception import DenyError
from ragger.navigator import Navigator, NavInsID
from ragger.firmware import Firmware
from ragger.error import ExceptionRAPDU
from ragger_bitcoin import RaggerClient

from .conftest import get_pseudorandom_keypair
from .instructions import register_wallet_instruction_approve, register_wallet_instruction_approve_no_save, register_wallet_instruction_approve_long, register_wallet_instruction_approve_unusual, register_wallet_instruction_reject, Instructions
import hmac
from hashlib import sha256
from typing import List

import pytest


def run_register_test(navigator: Navigator, client: RaggerClient, speculos_globals, wallet_policy:
                      WalletPolicy, instructions: Instructions,
                      test_name: str = "") -> None:
    wallet_policy_id, wallet_hmac = client.register_wallet(wallet_policy, navigator,
                                                           instructions=instructions,
                                                           testname=test_name)

    assert wallet_policy_id == wallet_policy.id

    assert hmac.compare_digest(
        hmac.new(speculos_globals.wallet_registration_key,
                 wallet_policy_id, sha256).digest(),
        wallet_hmac,
    )


def test_register_wallet_accept_legacy(navigator: Navigator, firmware: Firmware, client:
                                       RaggerClient, test_name: str, speculos_globals):
    run_register_test(navigator, client, speculos_globals, MultisigWallet(
        name="Cold storage",
        address_type=AddressType.LEGACY,
        threshold=2,
        keys_info=[
            "[5c9e228d/48'/1'/0'/0']tpubDEGquuorgFNb8bjh5kNZQMPtABJzoWwNm78FUmeoPkfRtoPF7JLrtoZeT3J3ybq1HmC3Rn1Q8wFQ8J5usanzups5rj7PJoQLNyvq8QbJruW",
            "[f5acc2fd/48'/1'/0'/0']tpubDFAqEGNyad35WQAZMmPD4vgBXnjH16RGciLdWekPe4f4d5JzoHVu1PS86Sy4Tm63vDf8rfV3UjifhrRuSUDfiZj5KPffTPyZ4ZXBKvjD8jm",
        ],
    ),
        instructions=register_wallet_instruction_approve(firmware),
        test_name=test_name)


def test_register_wallet_accept_sh_wit(navigator: Navigator, firmware: Firmware, client:
                                       RaggerClient, test_name: str, speculos_globals):
    run_register_test(navigator, client, speculos_globals, MultisigWallet(
        name="Cold storage",
        address_type=AddressType.SH_WIT,
        threshold=2,
        keys_info=[
            "[76223a6e/48'/1'/0'/1']tpubDE7NQymr4AFtcJXi9TaWZtrhAdy8QyKmT4U6b9qYByAxCzoyMJ8zw5d8xVLVpbTRAEqP8pVUxjLE2vDt1rSFjaiS8DSz1QcNZ8D1qxUMx1g",
            "[f5acc2fd/48'/1'/0'/1']tpubDFAqEGNyad35YgH8zxvxFZqNUoPtr5mDojs7wzbXQBHTZ4xHeVXG6w2HvsKvjBpaRpTmjYDjdPg5w2c6Wvu8QBkyMDrmBWdCyqkDM7reSsY",
        ],
    ),
        instructions=register_wallet_instruction_approve(firmware),
        test_name=test_name)


def test_register_wallet_accept_wit(navigator: Navigator, firmware: Firmware, client: RaggerClient, test_name: str, speculos_globals):
    run_register_test(navigator, client, speculos_globals, MultisigWallet(
        name="Cold storage",
        address_type=AddressType.WIT,
        threshold=2,
        keys_info=[
            "[76223a6e/48'/1'/0'/2']tpubDE7NQymr4AFtewpAsWtnreyq9ghkzQBXpCZjWLFVRAvnbf7vya2eMTvT2fPapNqL8SuVvLQdbUbMfWLVDCZKnsEBqp6UK93QEzL8Ck23AwF",
            "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
        ],
    ),
        instructions=register_wallet_instruction_approve(firmware),
        test_name=test_name)


def test_register_wallet_accept_wit_2of3(navigator: Navigator, firmware: Firmware, client:
                                         RaggerClient, test_name: str, speculos_globals):
    # A k-of-n multisig (k < n): the cleartext uses the "Any K of ..." wording
    # (as opposed to the n-of-n "Each of ...").
    run_register_test(navigator, client, speculos_globals, WalletPolicy(
        name="Cold storage",
        descriptor_template="wsh(sortedmulti(2,@0/**,@1/**,@2/**))",
        keys_info=[
            "[f5acc2fd/48'/1'/0'/1']tpubDFAqEGNyad35YgH8zxvxFZqNUoPtr5mDojs7wzbXQBHTZ4xHeVXG6w2HvsKvjBpaRpTmjYDjdPg5w2c6Wvu8QBkyMDrmBWdCyqkDM7reSsY",
            "[76223a6e/48'/1'/0'/2']tpubDE7NQymr4AFtewpAsWtnreyq9ghkzQBXpCZjWLFVRAvnbf7vya2eMTvT2fPapNqL8SuVvLQdbUbMfWLVDCZKnsEBqp6UK93QEzL8Ck23AwF",
            "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
        ],
    ),
        instructions=register_wallet_instruction_approve_long(firmware),
        test_name=test_name)


def test_register_wallet_with_long_name(navigator: Navigator, firmware: Firmware, client:
                                        RaggerClient, test_name: str, speculos_globals):
    name = "Cold storage with a pretty long name that requires 64 characters"
    assert len(name) == 64

    run_register_test(navigator, client, speculos_globals, MultisigWallet(
        name=name,
        address_type=AddressType.WIT,
        threshold=2,
        keys_info=[
            "[76223a6e/48'/1'/0'/2']tpubDE7NQymr4AFtewpAsWtnreyq9ghkzQBXpCZjWLFVRAvnbf7vya2eMTvT2fPapNqL8SuVvLQdbUbMfWLVDCZKnsEBqp6UK93QEzL8Ck23AwF",
            "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
        ],
    ),
        instructions=register_wallet_instruction_approve(firmware),
        test_name=test_name)


def test_register_wallet_reject_header(navigator: Navigator, firmware: Firmware, client:
                                       RaggerClient, test_name: str):
    if not firmware.name.startswith("nano"):
        pytest.skip()

    wallet = MultisigWallet(
        name="Cold storage",
        address_type=AddressType.WIT,
        threshold=2,
        keys_info=[
            "[76223a6e/48'/1'/0'/2']tpubDE7NQymr4AFtewpAsWtnreyq9ghkzQBXpCZjWLFVRAvnbf7vya2eMTvT2fPapNqL8SuVvLQdbUbMfWLVDCZKnsEBqp6UK93QEzL8Ck23AwF",
            "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
        ],
    )

    with pytest.raises(ExceptionRAPDU) as e:
        client.register_wallet(wallet, navigator,
                               instructions=register_wallet_instruction_reject(
                                   firmware),
                               testname=test_name)

    assert DeviceException.exc.get(e.value.status) == DenyError
    assert len(e.value.data) == 0


def test_register_wallet_invalid_pubkey_version(navigator: Navigator, firmware: Firmware, client:
                                                RaggerClient, test_name: str):
    # This is the same wallet policy as the test_register_wallet_accept_wit test,
    # but the external pubkey has the wrong BIP32 version (mainnet xpub instead of testnet tpub).
    # An older version of the app ignored the version for external pubkeys, while now it rejects it
    # if the version is wrong, as a sanity check.
    with pytest.raises(ExceptionRAPDU) as e:
        client.register_wallet(MultisigWallet(
            name="Cold storage",
            address_type=AddressType.WIT,
            threshold=2,
            keys_info=[
                "[76223a6e/48'/1'/0'/2']xpub6DjjtjxALtJSP9dKRKuhejeTpZc711gUGZyS9nCM5GAtrNTDuMBZD2FcndJoHst6LYNbJktm4NmJyKqspLi5uRmtnDMAdcPAf2jiSj9gFTX",
                "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
            ],
        ), navigator, instructions=register_wallet_instruction_approve(firmware), testname=test_name)
    assert DeviceException.exc.get(e.value.status) == IncorrectDataError
    assert len(e.value.data) == 0


def test_register_wallet_invalid_names(navigator: Navigator, firmware: Firmware, client:
                                       RaggerClient, test_name: str):
    too_long_name = "This wallet name is much too long since it requires 65 characters"
    assert len(too_long_name) == 65

    for invalid_name in [
        "",  # empty name not allowed
        too_long_name,  # 65 characters is too long
        " Test", "Test ",  # can't start with spaces
        "Tæst",  # characters out of allowed range
    ]:
        wallet = MultisigWallet(
            name=invalid_name,
            address_type=AddressType.WIT,
            threshold=2,
            keys_info=[
                "[76223a6e/48'/1'/0'/2']tpubDE7NQymr4AFtewpAsWtnreyq9ghkzQBXpCZjWLFVRAvnbf7vya2eMTvT2fPapNqL8SuVvLQdbUbMfWLVDCZKnsEBqp6UK93QEzL8Ck23AwF",
                "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
            ],
        )

        with pytest.raises(ExceptionRAPDU) as e:
            client.register_wallet(wallet, None,
                                   testname=test_name)

        assert DeviceException.exc.get(e.value.status) == IncorrectDataError
        # defined in error_codes.h
        EC_REGISTER_WALLET_UNACCEPTABLE_POLICY_NAME = 0x0000

        if invalid_name == too_long_name:
            # We don't return an error code for name too long
            assert len(e.value.data) == 0
        else:
            assert len(e.value.data) == 2
            error_code = int.from_bytes(e.value.data, 'big')
            assert error_code == EC_REGISTER_WALLET_UNACCEPTABLE_POLICY_NAME


def test_register_wallet_missing_key(client: RaggerClient):
    wallet = WalletPolicy(
        name="Missing a key",
        descriptor_template="wsh(multi(2,@0/**,@1/**))",
        keys_info=[
            "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
            # the second key is missing
        ],
    )

    with pytest.raises(ExceptionRAPDU) as e:
        client.register_wallet(wallet)
    assert DeviceException.exc.get(e.value.status) == IncorrectDataError
    assert len(e.value.data) == 0


def test_register_wallet_unsupported_policy(navigator: Navigator, firmware: Firmware, client:
                                            RaggerClient, test_name: str):
    # valid policies, but not supported (might change in the future)

    with pytest.raises(ExceptionRAPDU) as e:
        client.register_wallet(WalletPolicy(
            name="Unsupported",
            descriptor_template="pk(@0/**)",  # bare pubkey, not supported
            keys_info=[
                "[76223a6e/48'/1'/0'/2']tpubDE7NQymr4AFtewpAsWtnreyq9ghkzQBXpCZjWLFVRAvnbf7vya2eMTvT2fPapNqL8SuVvLQdbUbMfWLVDCZKnsEBqp6UK93QEzL8Ck23AwF",
            ]
        ),
            navigator,
            testname=test_name)

    assert DeviceException.exc.get(e.value.status) == NotSupportedError
    assert len(e.value.data) == 0


def test_register_wallet_musig_multiple_internal_keys(client: RaggerClient):
    # The device can only produce one partial signature per musig() key expression, therefore
    # musig() key expressions with more than one internal key are not supported.

    # defined in error_codes.h
    EC_REGISTER_WALLET_MUSIG_WITH_MULTIPLE_INTERNAL_KEYS = 0x0003

    keys_info = [
        # @0 and @1 are both internal
        "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
        "[f5acc2fd/48'/1'/0'/1']tpubDFAqEGNyad35YgH8zxvxFZqNUoPtr5mDojs7wzbXQBHTZ4xHeVXG6w2HvsKvjBpaRpTmjYDjdPg5w2c6Wvu8QBkyMDrmBWdCyqkDM7reSsY",
        "tpubDE7NQymr4AFtewpAsWtnreyq9ghkzQBXpCZjWLFVRAvnbf7vya2eMTvT2fPapNqL8SuVvLQdbUbMfWLVDCZKnsEBqp6UK93QEzL8Ck23AwF",
    ]

    for descriptor_template in [
        "tr(musig(@0,@1)/**,pk(@2/**))",
        "tr(musig(@2,@0,@1)/**)",
        "tr(@0/**,pk(musig(@1,@2,@0)/**))",
        "tr(@2/**,multi_a(1,@0/<2;3>/*,musig(@0,@1)/**))",
    ]:
        with pytest.raises(ExceptionRAPDU) as e:
            client.register_wallet(WalletPolicy(
                name="Musig with 2 internal keys",
                descriptor_template=descriptor_template,
                keys_info=keys_info,
            ))

        assert DeviceException.exc.get(e.value.status) == NotSupportedError
        assert len(e.value.data) == 2
        error_code = int.from_bytes(e.value.data, 'big')
        assert error_code == EC_REGISTER_WALLET_MUSIG_WITH_MULTIPLE_INTERNAL_KEYS


def test_register_wallet_too_many_internal_key_expressions(client: RaggerClient):
    # The same internal key can appear in many key expressions (with disjoint derivations), but
    # signing supports at most MAX_INTERNAL_KEY_EXPRESSIONS (8) key expressions with internal keys,
    # counting musig() key expressions that contain an internal key. Registration must reject
    # policies with more of them.

    # defined in error_codes.h
    EC_REGISTER_WALLET_TOO_MANY_INTERNAL_KEY_EXPRESSIONS = 0x0004

    internal_key = "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK"
    external_key = "tpubDE7NQymr4AFtewpAsWtnreyq9ghkzQBXpCZjWLFVRAvnbf7vya2eMTvT2fPapNqL8SuVvLQdbUbMfWLVDCZKnsEBqp6UK93QEzL8Ck23AwF"

    # @0/<2;3>/*, @0/<4;5>/*, ..., @0/<16;17>/*
    keys = [f"@0/<{2*i};{2*i+1}>/*" for i in range(1, 9)]
    leaves = [f"pk({k})" for k in keys]
    tree = (f"{{{{{{{leaves[0]},{leaves[1]}}},{{{leaves[2]},{leaves[3]}}}}},"
            f"{{{{{leaves[4]},{leaves[5]}}},{{{leaves[6]},{leaves[7]}}}}}}}")

    for descriptor_template, keys_info in [
        # key path + 8 leaves
        (f"tr(@0/<0;1>/*,{tree})", [internal_key]),
        # 9 key expressions in a single leaf
        (f"tr(@1/**,multi_a(1,@0/<0;1>/*,{','.join(keys)}))", [internal_key, external_key]),
        # a musig() with an internal key counts as an internal key expression
        (f"tr(musig(@0,@1)/<0;1>/*,multi_a(1,{','.join(keys)}))", [internal_key, external_key]),
        # same in segwit v0
        (f"wsh(multi(1,@0/<0;1>/*,{','.join(keys)}))", [internal_key]),
    ]:
        with pytest.raises(ExceptionRAPDU) as e:
            client.register_wallet(WalletPolicy(
                name="Too many internal keys",
                descriptor_template=descriptor_template,
                keys_info=keys_info,
            ))

        assert DeviceException.exc.get(e.value.status) == NotSupportedError
        assert len(e.value.data) == 2
        error_code = int.from_bytes(e.value.data, 'big')
        assert error_code == EC_REGISTER_WALLET_TOO_MANY_INTERNAL_KEY_EXPRESSIONS


def test_register_miniscript_long_policy(navigator: Navigator, firmware: Firmware, client:
                                         RaggerClient, test_name: str, speculos_globals):
    # This test makes sure that policies longer than 256 bytes work as expected on all devices
    wallet = WalletPolicy(
        name="Long policy",
        descriptor_template=f"wsh(and_v(and_v(v:pk(@0/**),or_c(pk(@1/**),or_c(pk(@2/**),v:older(1000)))),and_v(v:hash256(0563fb3e85cbc61b134941ad6610a2b0dfd77543dfb77a5433ff3cb538213807),and_v(v:hash256(ad3391a00bad00a6a03f907b3fcc2f369a88be038c63c7db7f43b01e097efbbe),hash256(137dfa9b54a538200c94e3c9dd1a59b431e3b89aef8093fc910df48a98cb06d9)))))",
        keys_info=[
            "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
            "tpubDE7NQymr4AFtewpAsWtnreyq9ghkzQBXpCZjWLFVRAvnbf7vya2eMTvT2fPapNqL8SuVvLQdbUbMfWLVDCZKnsEBqp6UK93QEzL8Ck23AwF",
            "tpubDDV6FDLcCieWUeN7R3vZK2Qs3KuQed3ScTY9EiwMXvyCkLjDbCb8RXaAgWDbkG4tW1BMKVF1zERHnyt78QKd4ZaAYGMJMpvHPwgSSU1AxZ3",
        ])

    wallet_id, wallet_hmac = client.register_wallet(wallet, navigator,
                                                    instructions=register_wallet_instruction_approve_long(
                                                        firmware),
                                                    testname=test_name)

    assert wallet_id == wallet.id

    assert hmac.compare_digest(
        hmac.new(speculos_globals.wallet_registration_key,
                 wallet_id, sha256).digest(),
        wallet_hmac,
    )

def test_register_wallet_minmax_relative_timelocks(navigator: Navigator, firmware: Firmware, client:
                                                   RaggerClient, test_name: str):
    # This test makes sure that the minimum and maximum values in the sane range for relative timelocks are accepted.
    # Since mixing height-based and time-based is not allowed, we separate them in different leaves of a taptree.
    wallet = WalletPolicy(
        name="Relative timelocks",
        descriptor_template="tr(@0/<0;1>/*,{thresh(3,pk(@0/<2;3>/*),s:pk(@1/<2;3>/*),s:pk(@2/<2;3>/*),sln:older(1),sln:older(65535)),thresh(3,pk(@0/<4;5>/*),s:pk(@1/<4;5>/*),s:pk(@2/<4;5>/*),sln:older(4194305),sln:older(4259839))})",
        keys_info=[
            "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
            "tpubDE7NQymr4AFtewpAsWtnreyq9ghkzQBXpCZjWLFVRAvnbf7vya2eMTvT2fPapNqL8SuVvLQdbUbMfWLVDCZKnsEBqp6UK93QEzL8Ck23AwF",
            "tpubDDV6FDLcCieWUeN7R3vZK2Qs3KuQed3ScTY9EiwMXvyCkLjDbCb8RXaAgWDbkG4tW1BMKVF1zERHnyt78QKd4ZaAYGMJMpvHPwgSSU1AxZ3",
        ])
    wallet_id, _ = client.register_wallet(wallet, navigator,
                                          instructions=register_wallet_instruction_approve_long(
                                              firmware, save_screenshot=False),
                                          testname=test_name)
    assert wallet_id == wallet.id

def test_register_wallet_not_sane_policy(navigator: Navigator, firmware: Firmware, client:
                                         RaggerClient, test_name: str):
    # pubkeys in the keys vector must be all different
    with pytest.raises(ExceptionRAPDU) as e:
        client.register_wallet(WalletPolicy(
            name="Unsupported policy",
            descriptor_template=f"wsh(c:andor(pk(@0/<0;1>/*),pk_k(@1/**),and_v(v:pk(@2/<2;3>/*),pk_k(@3/**))))",
            keys_info=[
                "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
                "tpubDE7NQymr4AFtewpAsWtnreyq9ghkzQBXpCZjWLFVRAvnbf7vya2eMTvT2fPapNqL8SuVvLQdbUbMfWLVDCZKnsEBqp6UK93QEzL8Ck23AwF",
                # the next key is again the internal pubkey, but without key origin information
                "tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
                "tpubDDV6FDLcCieWUeN7R3vZK2Qs3KuQed3ScTY9EiwMXvyCkLjDbCb8RXaAgWDbkG4tW1BMKVF1zERHnyt78QKd4ZaAYGMJMpvHPwgSSU1AxZ3",
            ]),
            navigator,
            testname=test_name
        )

    assert DeviceException.exc.get(e.value.status) == NotSupportedError
    assert len(e.value.data) == 2

    # defined in error_codes.h
    EC_REGISTER_WALLET_POLICY_NOT_SANE = 0x0001

    assert len(e.value.data) == 2
    error_code = int.from_bytes(e.value.data, 'big')
    assert error_code == EC_REGISTER_WALLET_POLICY_NOT_SANE

    # Key placeholders referring to the same key must have distinct derivations
    with pytest.raises(ExceptionRAPDU) as e:
        client.register_wallet(WalletPolicy(
            name="Unsupported policy",
            descriptor_template="wsh(thresh(3,pk(@0/**),s:pk(@1/**),s:pk(@0/**),sln:older(12960)))",
            keys_info=[
                "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
                "tpubDDV6FDLcCieWUeN7R3vZK2Qs3KuQed3ScTY9EiwMXvyCkLjDbCb8RXaAgWDbkG4tW1BMKVF1zERHnyt78QKd4ZaAYGMJMpvHPwgSSU1AxZ3",
            ]),
            navigator,
            testname=test_name
        )
    assert DeviceException.exc.get(e.value.status) == NotSupportedError
    assert len(e.value.data) == 2
    error_code = int.from_bytes(e.value.data, 'big')
    assert error_code == EC_REGISTER_WALLET_POLICY_NOT_SANE

    with pytest.raises(ExceptionRAPDU) as e:
        client.register_wallet(WalletPolicy(
            name="Unsupported policy",
            # even a partial overlap (derivation @0/1 being used twice) is not acceptable
            descriptor_template="wsh(thresh(3,pk(@0/**),s:pk(@1/**),s:pk(@0/<1;2>/*),sln:older(12960)))",
            keys_info=[
                "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
                "tpubDDV6FDLcCieWUeN7R3vZK2Qs3KuQed3ScTY9EiwMXvyCkLjDbCb8RXaAgWDbkG4tW1BMKVF1zERHnyt78QKd4ZaAYGMJMpvHPwgSSU1AxZ3",
            ]),
            navigator,
            testname=test_name
        )
    assert DeviceException.exc.get(e.value.status) == NotSupportedError
    assert len(e.value.data) == 2
    error_code = int.from_bytes(e.value.data, 'big')
    assert error_code == EC_REGISTER_WALLET_POLICY_NOT_SANE

    # Miniscript policy with timelock mixing
    with pytest.raises(ExceptionRAPDU) as e:
        client.register_wallet(WalletPolicy(
            name="Timelock mixing is bad",
            descriptor_template="wsh(thresh(2,c:pk_k(@0/**),ac:pk_k(@1/**),altv:after(1000000000),altv:after(100)))",
            keys_info=[
                "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
                "tpubDDV6FDLcCieWUeN7R3vZK2Qs3KuQed3ScTY9EiwMXvyCkLjDbCb8RXaAgWDbkG4tW1BMKVF1zERHnyt78QKd4ZaAYGMJMpvHPwgSSU1AxZ3",
            ]),
            navigator,
            testname=test_name
        )
    assert DeviceException.exc.get(e.value.status) == NotSupportedError
    assert len(e.value.data) == 2
    error_code = int.from_bytes(e.value.data, 'big')
    assert error_code == EC_REGISTER_WALLET_POLICY_NOT_SANE

    # Miniscript policy that does not always require a signature
    with pytest.raises(ExceptionRAPDU) as e:
        client.register_wallet(WalletPolicy(
            name="No need for sig",
            descriptor_template="wsh(or_d(multi(1,@0/**),or_b(multi(3,@1/**,@2/**,@3/**),su:after(500000))))",
            keys_info=[
                "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
                "tpubDDV6FDLcCieWUeN7R3vZK2Qs3KuQed3ScTY9EiwMXvyCkLjDbCb8RXaAgWDbkG4tW1BMKVF1zERHnyt78QKd4ZaAYGMJMpvHPwgSSU1AxZ3",
                "tpubDF6JT5K4izwALMpFv7fQrpWr5bGUMEoWphkzTVJH8jTfgirNEgGZnxsWJDCCxhg2UnW5RcD9Tx8aVAdoM734X5bnRGmJUujz26uQ5gAC1nE",
                "tpubDF4kujkh5dAhC1pFgBToZybXdvJFXXGX4BWdDxWqP7EUpG8gxkfMQeDjGPDnTr9e4NrkFmDM1ocav3Jz6x79CRZbxGr9dzFokJLuvDDnyRh",
            ]),
            navigator,
            testname=test_name
        )
    assert DeviceException.exc.get(e.value.status) == NotSupportedError
    assert len(e.value.data) == 2
    error_code = int.from_bytes(e.value.data, 'big')
    assert error_code == EC_REGISTER_WALLET_POLICY_NOT_SANE

    # Malleable policy, even if it requires a signature
    with pytest.raises(ExceptionRAPDU) as e:
        client.register_wallet(WalletPolicy(
            name="Malleable",
            descriptor_template="wsh(c:andor(ripemd160(6ad07d21fd5dfc646f0b30577045ce201616b9ba),pk_h(@0/**),and_v(v:hash256(8a35d9ca92a48eaade6f53a64985e9e2afeb74dcf8acb4c3721e0dc7e4294b25),pk_h(@1/**))))",
            keys_info=[
                "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
                "tpubDDV6FDLcCieWUeN7R3vZK2Qs3KuQed3ScTY9EiwMXvyCkLjDbCb8RXaAgWDbkG4tW1BMKVF1zERHnyt78QKd4ZaAYGMJMpvHPwgSSU1AxZ3",
            ]),
            navigator,
            testname=test_name
        )
    assert DeviceException.exc.get(e.value.status) == NotSupportedError
    assert len(e.value.data) == 2
    error_code = int.from_bytes(e.value.data, 'big')
    assert error_code == EC_REGISTER_WALLET_POLICY_NOT_SANE

    # Relative timelocks outside of the sane range.
    # Not testing for older(0), since it's already rejected by the miniscript parser, which enforces 1 <= n < 2^31,
    # and is therefore rejected with IncorrectDataError rather than NotSupportedError.
    INVALID_RELATIVE_TIMELOCKS = [65536, (1 << 22) + 0, (1 << 22) + 65536]
    for invalid_timelock in INVALID_RELATIVE_TIMELOCKS:
        with pytest.raises(ExceptionRAPDU) as e:
            client.register_wallet(WalletPolicy(
                name="Invalid relative timelock",
                descriptor_template=f"wsh(and_v(v:pk(@0/**),older({invalid_timelock})))",
                keys_info=[
                    "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
                ],
            ),
                navigator,
                testname=test_name
            )
        assert DeviceException.exc.get(e.value.status) == NotSupportedError
        assert len(e.value.data) == 2
        error_code = int.from_bytes(e.value.data, 'big')
        assert error_code == EC_REGISTER_WALLET_POLICY_NOT_SANE
        # repeat the test for a taproot policy
        with pytest.raises(ExceptionRAPDU) as e:
            client.register_wallet(WalletPolicy(
                name="Invalid relative timelock",
                descriptor_template=f"tr(@0/<0;1>/*,and_v(v:pk(@0/<2;3>/*),older({invalid_timelock})))",
                keys_info=[
                    "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
                ],
            ),
                navigator,
                testname=test_name
            )
        assert DeviceException.exc.get(e.value.status) == NotSupportedError
        assert len(e.value.data) == 2
        error_code = int.from_bytes(e.value.data, 'big')
        assert error_code == EC_REGISTER_WALLET_POLICY_NOT_SANE


    # Miniscript policy exceeding the 201 ops limit only when satisfying the multi in the second branch
    # of the or_d. The ops of that branch are only accounted for if the dissatisfaction of the 'u:'
    # wrapper (via its constant 0 branch) is.
    keys = ",".join(f"@{i}/**" for i in range(10))
    with pytest.raises(ExceptionRAPDU) as e:
        client.register_wallet(WalletPolicy(
            name="Too many ops",
            descriptor_template=f"wsh(or_d(utv:or_i(jjjjjjjjjj:pk(@10/**),jjjjjjjjjj:pk(@11/**)),or_i(jjjjjjjjjjjjj:multi(1,{keys}),jjjjjjjjjjjjj:pk(@12/**))))",
            keys_info=[
                "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
                "tpubDE7NQymr4AFtewpAsWtnreyq9ghkzQBXpCZjWLFVRAvnbf7vya2eMTvT2fPapNqL8SuVvLQdbUbMfWLVDCZKnsEBqp6UK93QEzL8Ck23AwF",
                "tpubDDV6FDLcCieWUeN7R3vZK2Qs3KuQed3ScTY9EiwMXvyCkLjDbCb8RXaAgWDbkG4tW1BMKVF1zERHnyt78QKd4ZaAYGMJMpvHPwgSSU1AxZ3",
                "tpubDF6JT5K4izwALMpFv7fQrpWr5bGUMEoWphkzTVJH8jTfgirNEgGZnxsWJDCCxhg2UnW5RcD9Tx8aVAdoM734X5bnRGmJUujz26uQ5gAC1nE",
                "tpubDF4kujkh5dAhC1pFgBToZybXdvJFXXGX4BWdDxWqP7EUpG8gxkfMQeDjGPDnTr9e4NrkFmDM1ocav3Jz6x79CRZbxGr9dzFokJLuvDDnyRh",
                "tpubDDcwGjxKph1xkiAnzvpgdnTeaEhVnH9d766yqvd16JN7EmPW9qSwnbco7kZwPd7UbyEwRojYGUaHT1UULbdqAjGQzeCy3qdZEwZLRmpzwZV",
                "tpubDD7LLJNCVTKQiB41FH3NyJPzMUNroRtzzY3WFAzKZDikrMpw9PJTi6A2Yes5Tamin4wsgJ4JLsj2AVUSvQqP2T6q3bztu7obRuU3Lrh4eTw",
                "tpubDCDraP1C24GGX6BHCewLBWbKQRNGACfz8JjyKXYoZjEJWeGV5Ng43FL31MryaiqeBjdC5dPUZD2zqnmMe6gqrYEstnu8pmJZYp3AQmhzQ6G",
                "tpubDCczwGSwQAF9Z5gTqL3tjznCFC9De5kFBLGdJJuj3UogVyYXVG7HuFdNsvJ9oDtvn4waeawS8XvRpBfbAZaDv1pGRiZdc9qnQhLKTS8eWXH",
                "tpubD6NzVbkrYhZ4YAPXpMw61GrdqXJJEiYhHo6wxVkfwZgUged5qXm6Df4NLf8ZTFXxW1UhxDKGeKdAVxZtmodC8KfR7SqmW6LGQfDGfnFLmQ6",
                "tpubD6NzVbkrYhZ4WLczPJWReQycCJdd6YVWXubbVUFnJ5KgU5MDQrD998ZJLSmaB7GVcCnJSDWprxmrGkJ6SvgQC6QAffVpqSvonXmeizXcrkN",
                "tpubDFY2NoEHyYsp4J98UCMAaRT5LzRYeXjWqh2txK2RsxPAR5YWKWyTeZBBncRJ7z5nL5RUQPEgycbgbbmywbeLaH9yWK6rnFAYQn28HyiYc1Y",
                "tpubDEGquuorgFNb8bjh5kNZQMPtABJzoWwNm78FUmeoPkfRtoPF7JLrtoZeT3J3ybq1HmC3Rn1Q8wFQ8J5usanzups5rj7PJoQLNyvq8QbJruW",
            ]),
            navigator,
            testname=test_name
        )
    assert DeviceException.exc.get(e.value.status) == NotSupportedError
    assert len(e.value.data) == 2
    error_code = int.from_bytes(e.value.data, 'big')
    assert error_code == EC_REGISTER_WALLET_POLICY_NOT_SANE

    # Miniscript policy exceeding the 201 ops limit only when satisfying the multi in the Z branch
    # of the andor. The ops of that branch are only accounted for if the dissatisfaction of X (rather
    # than of Y, which can't be dissatisfied) is used for that satisfaction path.
    with pytest.raises(ExceptionRAPDU) as e:
        client.register_wallet(WalletPolicy(
            name="Too many ops",
            descriptor_template=f"wsh(t:andor(pk(@10/**),v:or_i(jjjjjjjjjjj:pk(@11/**),jjjjjjjjjjj:pk(@12/**)),v:or_i(jjjjjjjjjjj:multi(1,{keys}),jjjjjjjjjjj:pk(@13/**))))",
            keys_info=[
                "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
                "tpubDE7NQymr4AFtewpAsWtnreyq9ghkzQBXpCZjWLFVRAvnbf7vya2eMTvT2fPapNqL8SuVvLQdbUbMfWLVDCZKnsEBqp6UK93QEzL8Ck23AwF",
                "tpubDDV6FDLcCieWUeN7R3vZK2Qs3KuQed3ScTY9EiwMXvyCkLjDbCb8RXaAgWDbkG4tW1BMKVF1zERHnyt78QKd4ZaAYGMJMpvHPwgSSU1AxZ3",
                "tpubDF6JT5K4izwALMpFv7fQrpWr5bGUMEoWphkzTVJH8jTfgirNEgGZnxsWJDCCxhg2UnW5RcD9Tx8aVAdoM734X5bnRGmJUujz26uQ5gAC1nE",
                "tpubDF4kujkh5dAhC1pFgBToZybXdvJFXXGX4BWdDxWqP7EUpG8gxkfMQeDjGPDnTr9e4NrkFmDM1ocav3Jz6x79CRZbxGr9dzFokJLuvDDnyRh",
                "tpubDDcwGjxKph1xkiAnzvpgdnTeaEhVnH9d766yqvd16JN7EmPW9qSwnbco7kZwPd7UbyEwRojYGUaHT1UULbdqAjGQzeCy3qdZEwZLRmpzwZV",
                "tpubDD7LLJNCVTKQiB41FH3NyJPzMUNroRtzzY3WFAzKZDikrMpw9PJTi6A2Yes5Tamin4wsgJ4JLsj2AVUSvQqP2T6q3bztu7obRuU3Lrh4eTw",
                "tpubDCDraP1C24GGX6BHCewLBWbKQRNGACfz8JjyKXYoZjEJWeGV5Ng43FL31MryaiqeBjdC5dPUZD2zqnmMe6gqrYEstnu8pmJZYp3AQmhzQ6G",
                "tpubDCczwGSwQAF9Z5gTqL3tjznCFC9De5kFBLGdJJuj3UogVyYXVG7HuFdNsvJ9oDtvn4waeawS8XvRpBfbAZaDv1pGRiZdc9qnQhLKTS8eWXH",
                "tpubD6NzVbkrYhZ4YAPXpMw61GrdqXJJEiYhHo6wxVkfwZgUged5qXm6Df4NLf8ZTFXxW1UhxDKGeKdAVxZtmodC8KfR7SqmW6LGQfDGfnFLmQ6",
                "tpubD6NzVbkrYhZ4WLczPJWReQycCJdd6YVWXubbVUFnJ5KgU5MDQrD998ZJLSmaB7GVcCnJSDWprxmrGkJ6SvgQC6QAffVpqSvonXmeizXcrkN",
                "tpubDFY2NoEHyYsp4J98UCMAaRT5LzRYeXjWqh2txK2RsxPAR5YWKWyTeZBBncRJ7z5nL5RUQPEgycbgbbmywbeLaH9yWK6rnFAYQn28HyiYc1Y",
                "tpubDEGquuorgFNb8bjh5kNZQMPtABJzoWwNm78FUmeoPkfRtoPF7JLrtoZeT3J3ybq1HmC3Rn1Q8wFQ8J5usanzups5rj7PJoQLNyvq8QbJruW",
                "tpubDE7NQymr4AFtcJXi9TaWZtrhAdy8QyKmT4U6b9qYByAxCzoyMJ8zw5d8xVLVpbTRAEqP8pVUxjLE2vDt1rSFjaiS8DSz1QcNZ8D1qxUMx1g",
            ]),
            navigator,
            testname=test_name
        )
    assert DeviceException.exc.get(e.value.status) == NotSupportedError
    assert len(e.value.data) == 2
    error_code = int.from_bytes(e.value.data, 'big')
    assert error_code == EC_REGISTER_WALLET_POLICY_NOT_SANE


def test_register_unusual_singlesig_accounts(navigator: Navigator, firmware: Firmware, client:
                                             RaggerClient, test_name: str, speculos_globals):
    # Tests that it is possible to register policies for single-signature using unusual paths

    run_register_test(navigator, client, speculos_globals, WalletPolicy(
        name="Unusual Legacy",
        descriptor_template="pkh(@0/**)",
        keys_info=["[f5acc2fd/44'/1'/3']tpubDCwYjpDhUdPGW815u9VExvLRXDAHehcnkNfjqiwSvJp7NizpAGsX3Qfq9A173rES9vF17HgeqXBUvodRTyeTHCeAvg7gVgDE19mudggheN1"]
    ),
        instructions=register_wallet_instruction_approve_unusual(firmware),
        test_name=f"{test_name}_Unusual_Legacy")

    run_register_test(navigator, client, speculos_globals, WalletPolicy(
        name="Unusual Nested SegWit",
        descriptor_template="sh(wpkh(@0/**))",
        keys_info=["[f5acc2fd/44'/1'/3']tpubDCwYjpDhUdPGW815u9VExvLRXDAHehcnkNfjqiwSvJp7NizpAGsX3Qfq9A173rES9vF17HgeqXBUvodRTyeTHCeAvg7gVgDE19mudggheN1"]
    ),
        instructions=register_wallet_instruction_approve_unusual(firmware),
        test_name=f"{test_name}_Unusual_Nested_Segwit")

    run_register_test(navigator, client, speculos_globals, WalletPolicy(
        name="Unusual Native SegWit",
        descriptor_template="wpkh(@0/**)",
        keys_info=["[f5acc2fd/44'/1'/3']tpubDCwYjpDhUdPGW815u9VExvLRXDAHehcnkNfjqiwSvJp7NizpAGsX3Qfq9A173rES9vF17HgeqXBUvodRTyeTHCeAvg7gVgDE19mudggheN1"]
    ),
        instructions=register_wallet_instruction_approve_unusual(firmware),
        test_name=f"{test_name}_Unusual_Native_Segwit")

    run_register_test(navigator, client, speculos_globals, WalletPolicy(
        name="Unusual Taproot",
        descriptor_template="tr(@0/**)",
        keys_info=["[f5acc2fd/44'/1'/3']tpubDCwYjpDhUdPGW815u9VExvLRXDAHehcnkNfjqiwSvJp7NizpAGsX3Qfq9A173rES9vF17HgeqXBUvodRTyeTHCeAvg7gVgDE19mudggheN1"]
    ),
        instructions=register_wallet_instruction_approve_unusual(firmware),
        test_name=f"{test_name}_Unusual_Taproot")


def test_register_wallet_tr_script_pk(navigator: Navigator, firmware: Firmware, client: RaggerClient, test_name: str, speculos_globals):
    run_register_test(navigator, client, speculos_globals, WalletPolicy(
        name="Taproot foreign internal key, and our script key",
        descriptor_template="tr(@0/**,pk(@1/**))",
        keys_info=[
            "[76223a6e/48'/1'/0'/2']tpubDE7NQymr4AFtewpAsWtnreyq9ghkzQBXpCZjWLFVRAvnbf7vya2eMTvT2fPapNqL8SuVvLQdbUbMfWLVDCZKnsEBqp6UK93QEzL8Ck23AwF",
            "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
        ],
    ),
        instructions=register_wallet_instruction_approve(firmware),
        test_name=test_name)


def test_register_wallet_tr_with_nums_keypath(navigator: Navigator, firmware: Firmware, client:
                                              RaggerClient, test_name: str, speculos_globals):
    # The taproot keypath is unspendable; the UX must explicitly mark it as a 'dummy' key.
    # The tpub for @0 is obtained by using the NUMS (Nothing-Up-My-Sleeve) key defined in BIP-0341,
    # and using 32 zero bytes as the chaincode.
    # It is important that the app can detect and clearly communicate to the user that the key is
    # a dummy one, therefore unusable for spending.
    run_register_test(navigator, client, speculos_globals, WalletPolicy(
        name="Taproot unspendable keypath",
        descriptor_template="tr(@0/**,pk(@1/**))",
        keys_info=[
            "tpubD6NzVbkrYhZ4WLczPJWReQycCJdd6YVWXubbVUFnJ5KgU5MDQrD998ZJLSmaB7GVcCnJSDWprxmrGkJ6SvgQC6QAffVpqSvonXmeizXcrkN",
            "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
        ],
    ),
        instructions=register_wallet_instruction_approve(firmware),
        test_name=test_name)


def test_register_wallet_tr_script_sortedmulti(navigator: Navigator, firmware: Firmware, client:
                                               RaggerClient, test_name: str, speculos_globals):
    run_register_test(navigator, client, speculos_globals, WalletPolicy(
        name="Taproot single-key or multisig 2-of-2",
        descriptor_template="tr(@0/**,sortedmulti_a(2,@1/**,@2/**))",
        keys_info=[
            "[f5acc2fd/48'/1'/0'/1']tpubDFAqEGNyad35YgH8zxvxFZqNUoPtr5mDojs7wzbXQBHTZ4xHeVXG6w2HvsKvjBpaRpTmjYDjdPg5w2c6Wvu8QBkyMDrmBWdCyqkDM7reSsY",
            "[76223a6e/48'/1'/0'/2']tpubDE7NQymr4AFtewpAsWtnreyq9ghkzQBXpCZjWLFVRAvnbf7vya2eMTvT2fPapNqL8SuVvLQdbUbMfWLVDCZKnsEBqp6UK93QEzL8Ck23AwF",
            "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
        ],
    ),
        instructions=register_wallet_instruction_approve_long(firmware),
        test_name=test_name)

def test_register_wallet_tr_script_multi_leaf(navigator: Navigator, firmware: Firmware, client:
                                              RaggerClient, test_name: str, speculos_globals):
    # A taproot with a two-leaf script tree, so the cleartext renders MORE THAN TWO spending paths:
    # - the key path ("Primary spending path" or "Primary path");
    # - plus one "Spending path #N" per leaf.
    # Exercises the numbered multi-path layout (Primary + #1 + #2).
    run_register_test(navigator, client, speculos_globals, WalletPolicy(
        name="Taproot key or one of two script keys",
        descriptor_template="tr(@0/**,{pk(@1/**),pk(@2/**)})",
        keys_info=[
            "[f5acc2fd/48'/1'/0'/1']tpubDFAqEGNyad35YgH8zxvxFZqNUoPtr5mDojs7wzbXQBHTZ4xHeVXG6w2HvsKvjBpaRpTmjYDjdPg5w2c6Wvu8QBkyMDrmBWdCyqkDM7reSsY",
            "[76223a6e/48'/1'/0'/2']tpubDE7NQymr4AFtewpAsWtnreyq9ghkzQBXpCZjWLFVRAvnbf7vya2eMTvT2fPapNqL8SuVvLQdbUbMfWLVDCZKnsEBqp6UK93QEzL8Ck23AwF",
            "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
        ],
    ),
        instructions=register_wallet_instruction_approve_long(firmware),
        test_name=test_name)


def test_register_wallet_max_derivation_steps(navigator: Navigator, firmware: Firmware, client:
                                               RaggerClient, test_name: str, speculos_globals):
    # Test that we can register a wallet with MAX_BIP388_XPUB_DERIVATION_STEPS (8) derivation steps
    # This key has 8 derivation steps: 48'/1'/0'/2'/0'/1'/2'/3'
    # Using a valid xpub from existing tests but with 8-step derivation path
    run_register_test(navigator, client, speculos_globals, WalletPolicy(
        name="Max derivation",
        descriptor_template="wpkh(@0/**)",
        keys_info=[
            "[f5acc2fd/48'/1'/0'/2'/0'/1'/2'/3']tpubDNTK3WZ6g6eZBbCYCdFMpkCNvEqMxYexWRyqrGDkC5WDsNJdUk95z9wHWm6rBZeeMRxKafnuJzT8TqUs94A11KKkW9wT1pcFQShC9p3Vcxi",
        ],
    ),
        instructions=register_wallet_instruction_approve_no_save(firmware),
        test_name=test_name)


def test_register_wallet_too_many_derivation_steps(navigator: Navigator, firmware: Firmware, client:
                                                    RaggerClient, test_name: str):
    # Test that we cannot register a wallet with MAX_BIP388_XPUB_DERIVATION_STEPS + 1 (9) derivation steps
    # This key has 9 derivation steps: 48'/1'/0'/2'/0'/1'/2'/3'/4'
    wallet = WalletPolicy(
        name="Too many steps",
        descriptor_template="wpkh(@0/**)",
        keys_info=[
            "[f5acc2fd/48'/1'/0'/2'/0'/1'/2'/3'/4']tpubDR1MRwnrfYuCbZ5dvozygap7EkR1pRXfwKhfCEpMTHtzrtN78MnFeipS2Vq9Nr3WHSurdqmrPfm5yQH5ikxJhYUTK12VxmqfTKR8hUF8mty",
        ],
    )

    with pytest.raises(ExceptionRAPDU) as e:
        client.register_wallet(wallet)

    assert DeviceException.exc.get(e.value.status) == IncorrectDataError


# an app that does not bound the policy depth accepts the policy below and waits for a confirmation
# that never comes, as no navigator is passed; the timeout turns that wait into a failure
@pytest.mark.timeout(60)
def test_register_wallet_deep_wrapper_chain(client: RaggerClient):
    """A policy far deeper than its template must be refused, without crashing the app."""
    # "n:" maps B -> B, so the chain type-checks whatever its length, and each wrapper adds an AST
    # level for one template byte. 59 of them describe a 60-level policy in 74 bytes, and still fit
    # the app's policy buffer (MAX_WALLET_POLICY_BYTES), so the deep walk is really reached.
    wallet = WalletPolicy(
        name="Wrapper chain",
        descriptor_template="wsh(" + "n" * 59 + ":pk(@0/**))",
        keys_info=["[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK"],
    )

    with pytest.raises(ExceptionRAPDU) as e:
        client.register_wallet(wallet)

    assert DeviceException.exc.get(e.value.status) == IncorrectDataError
    assert len(e.value.data) == 0

    # a crash would have closed the connection
    assert len(client.get_master_fingerprint()) == 4


def test_register_wallet_max_depth(navigator: Navigator, firmware: Firmware, client:
                                   RaggerClient):
    """Registers the deepest policies that the app accepts, which must succeed."""

    # limits copied from the app; keep in sync
    MAX_DEPTH = 16          # MAX_PARSE_SCRIPT_RECURSION_DEPTH, src/common/wallet.h
    MAX_THRESH_NESTING = 4  # src/common/wallet.h

    policies = [
        # wsh() takes one level, leaving MAX_DEPTH - 1 for the wrappers
        "wsh(" + "n" * (MAX_DEPTH - 1) + ":pk(@0/**))",
        ("wsh(" + "thresh(1," * MAX_THRESH_NESTING + "pk(@0/**)"
         + ")" * MAX_THRESH_NESTING + ")"),
    ]

    for descriptor_template in policies:
        wallet = WalletPolicy(name="Deep policy",
                              descriptor_template=descriptor_template,
                              keys_info=["[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK"])

        wallet_id, _ = client.register_wallet(
            wallet,
            navigator,
            instructions=register_wallet_instruction_approve_no_save(firmware))
        assert wallet_id == wallet.id


# limit copied from the app; keep in sync
MAX_N_KEYS_IN_WALLET_POLICY = 20  # src/common/wallet.h

INTERNAL_KEY = "[f5acc2fd/48'/1'/0'/2']tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK"


def keys_info_with_n_keys(n_keys: int) -> List[str]:
    # one internal key, followed by n_keys - 1 distinct external keys
    return [INTERNAL_KEY] + [get_pseudorandom_keypair(f"cosigner {i}")[0]
                             for i in range(1, n_keys)]


def keys_list(first: int, last: int) -> str:
    return ",".join(f"@{i}/**" for i in range(first, last))


@pytest.mark.parametrize("descriptor_template", [
    # multi/multi_a are limited to 16 keys, so the keys are split in two halves
    f"wsh(or_d(multi(2,{keys_list(0, 10)}),multi(2,{keys_list(10, 20)})))",
    f"tr(@0/**,{{multi_a(2,{keys_list(1, 11)}),multi_a(2,{keys_list(11, 20)})}})",
])
def test_register_wallet_max_keys(navigator: Navigator, firmware: Firmware, client: RaggerClient,
                                  speculos_globals, descriptor_template: str):
    run_register_test(navigator, client, speculos_globals, WalletPolicy(
        name="Max keys",
        descriptor_template=descriptor_template,
        keys_info=keys_info_with_n_keys(MAX_N_KEYS_IN_WALLET_POLICY),
    ),
        instructions=register_wallet_instruction_approve_no_save(firmware))


def test_register_wallet_too_many_keys(client: RaggerClient):
    n_keys = MAX_N_KEYS_IN_WALLET_POLICY + 1
    wallet = WalletPolicy(
        name="Too many keys",
        descriptor_template=(f"wsh(or_d(multi(2,{keys_list(0, n_keys // 2)}),"
                             f"multi(2,{keys_list(n_keys // 2, n_keys)})))"),
        keys_info=keys_info_with_n_keys(n_keys),
    )

    with pytest.raises(ExceptionRAPDU) as e:
        client.register_wallet(wallet)

    assert DeviceException.exc.get(e.value.status) == NotSupportedError
    assert len(e.value.data) == 0
