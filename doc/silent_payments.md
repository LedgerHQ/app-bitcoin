# Silent payments

The Ledger Bitcoin app can sign inputs that spend silent payment outputs, as defined in [BIP-0352](https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki). It follows the Signer role of [BIP-0376](https://github.com/bitcoin/bips/blob/master/bip-0376.mediawiki), which defines the `PSBT_IN_SP_TWEAK` input field, except for the [differences](#differences-from-bip-0376) listed below.

BIP-0376 is a Draft: the type of the `PSBT_IN_SP_TWEAK` field (`0x20`) might still change.

This document is aimed at developers of software wallets. The support is part of the existing `SIGN_PSBT` command (see [bitcoin.md](bitcoin.md#sign_psbt)): there is no new command, and the client libraries of this repository need no change, as they forward to the device the PSBT fields that they do not know. The versions of the app that do not support silent payments (see the [CHANGELOG](../CHANGELOG.md)) ignore the field: for them, such an input is external, and it is not signed.

Only spending is supported; see [Not supported](#not-supported) for what is left out, which includes sending to silent payment addresses.

## Specs

A silent payment output is a P2TR output whose output key is `P = B_spend + tweak*G`, where `B_spend` is the spend public key of the recipient; unlike for BIP-0086 outputs, there is no BIP-0341 tweak. It is spent through the taproot key path with the private key `d = (b_spend + tweak) mod n`.

- The spend key is the key of the device at `m/352'/coin_type'/account'/0'/0`, as specified in BIP-0352. `coin_type` is `0` on mainnet and `1` on testnet.
- Silent payment inputs are only recognized when signing with the default BIP-0086 wallet policy `tr(@0/**)`, with key origin `m/86'/coin_type'/account'`. The `account` of the spend key is the same as the one of the wallet policy (hence, it is at most 100, as for any default wallet policy). The account is therefore fixed by the wallet policy: the PSBT only provides the tweak, and the app only signs if the resulting key is the key of the output being spent.
- Silent payment inputs are not recognized for BIP-0322 message signatures, nor when the app is started from the Exchange app (swap).

In every other case, the `PSBT_IN_SP_TWEAK` field is ignored: as in the versions of the app that do not support silent payments, an input is internal only if it belongs to the wallet policy.

Both the outputs of the wallet policy and the silent payment outputs of the account are P2TR outputs spent through the key path: they can be spent together in the same transaction.

The app cannot tell what the tweak was computed from. It signs for any P2TR output whose x-only output key is the x coordinate of `B_spend + tweak*G`, for the `tweak` in the PSBT. Besides the silent payment outputs, these are the P2TR outputs whose output key is `B_spend + k*G` or `-B_spend + k*G`, for any number `k` other than `0` that the software wallet knows: for instance, the keys derived without hardening from `m/352'/coin_type'/account'/0'`, and the taproot outputs whose internal key is `B_spend` or such a key. `B_spend` should only be used in silent payment addresses, and no other key should be derived without hardening from `m/352'/coin_type'/account'/0'`: any P2TR output with such a key can be spent with an ordinary review of the default taproot account.

## How an input is recognized

The inputs of the wallet policy are recognized as usual, and the `PSBT_IN_SP_TWEAK` field is not even read for them. Before the transaction is shown to the user, each of the other inputs is checked: it is a *silent payment input* if all of the following hold:

- it contains the `PSBT_IN_SP_TWEAK` field (key type `0x20`, no key data);
- the value of the field is a `tweak` with `0 < tweak < n`;
- the scriptPubKey of the output being spent is P2TR, and its output key is the x coordinate of `B_spend + tweak*G`.

If the field is present, but its value is not exactly 32 bytes, the command fails with `SW_INCORRECT_DATA` (`0x6A80`), with error code `EC_SIGN_PSBT_INVALID_SP_TWEAK` (`0x0018`). If any other condition fails, the device cannot tell that the output is its own (it might be a silent payment to someone else): the input is external, and it is never signed. As for any other external input, the user is warned if the transaction has other inputs to sign, and the command fails otherwise.

A silent payment input is then handled like the taproot inputs of the wallet policy:

- it must have a `PSBT_IN_WITNESS_UTXO`: if it only has a `PSBT_IN_NON_WITNESS_UTXO`, the command fails with `SW_INCORRECT_DATA`, with error code `EC_SIGN_PSBT_MISSING_WITNESSUTXO_FOR_SEGWIT` (`0x0007`);
- it must not have a `PSBT_IN_REDEEM_SCRIPT`, which cannot match a P2TR output; otherwise, the command fails with `SW_INCORRECT_DATA`, with error code `EC_SIGN_PSBT_MISMATCHING_REDEEM_SCRIPT` (`0x000b`);
- the same sighash rules and warnings apply: `SIGHASH_DEFAULT` and `SIGHASH_ALL` are always accepted, while the other supported sighash types require the non-default sighash setting;
- its amount is counted among the funds that the user is spending.

The review on the device is the same as for any other transaction of the account: nothing tells the silent payment inputs apart, and where the review names the account, as it does with a non-default sighash type, it names the default taproot account.

After the user approves the transaction, the app computes `d = (b_spend + tweak) mod n` for each silent payment input. As a last defense, since the same was already checked with the public keys, it does not sign unless the x coordinate of `d*G` is the output key of the output being spent: the command would fail with `SW_BAD_STATE` (`0xB007`).

## Differences from BIP-0376

- BIP-0376 requires the Signer to fail if the tweak does not lead to the key of the output being spent. The app never signs such an input, but it does not fail the request because of it: as it cannot tell whose input it is, it handles it like any other external input.
- The app never reduces the value of the field modulo `n`: an input whose tweak is `0`, or not smaller than `n`, is not recognized.

## What the PSBT must contain

BIP-0376 defines its fields for PSBTv2 only. The device cannot enforce it, as the client libraries convert a PSBTv0 before sending it: it is up to the software wallet not to use these fields in a PSBTv0. For each silent payment input:

- `PSBT_IN_SP_TWEAK` (`0x20`): no key data; the value is the 32-byte `tweak`, as a big-endian number. If the output was received to a labeled address, the tweak includes the tweak of the label, as specified in BIP-0376; the app expects their sum reduced modulo `n` (see the [differences](#differences-from-bip-0376)).
- `PSBT_IN_WITNESS_UTXO`: the amount and the scriptPubKey of the output being spent.

The `PSBT_IN_SP_SPEND_BIP32_DERIVATION` field (`0x1f`) is not needed, and it is ignored: BIP-0376 allows the Signer to find the spend key by other means, and here the spend key only depends on the account of the wallet policy. An input whose spend key belongs to another account is not signed, whatever that field says.

## What the app returns

The signature for a silent payment input is a BIP-0340 signature for the BIP-0341 key path, and it is yielded in the same way as any other taproot key path signature (see [bitcoin.md](bitcoin.md#sign_psbt)): the public key is the 32-byte x-only output key of the output being spent, and there is no tapleaf hash. The signature is 64 bytes long, or 65 bytes with the sighash byte if the sighash type is not `SIGHASH_DEFAULT`.

The software wallet stores it in the PSBT as `PSBT_IN_TAP_KEY_SIG`, as for any other taproot key path spend.

## Change outputs

Outputs are processed exactly as in any other transaction. Change is only recognized for the wallet policy, that is, for the BIP-0086 change addresses of the same account. The app cannot recognize the change that is sent to a silent payment address of the account, like the one of the change label of BIP-0352, since that takes the scan key, which the device does not have: such an output is shown to the user like any other external output.

## Keys of the silent payment address

A silent payment address is made of a scan public key and a spend public key.

The spend public key `B_spend` of an account (from 0 to 100, as these are the accounts of the default wallet policies) can be obtained with `GET_EXTENDED_PUBKEY` (see [bitcoin.md](bitcoin.md#get_extended_pubkey)), at the path `m/352'/coin_type'/account'/0'/0`. This path is not among the ones that the app exports without the user's approval: with `display` equal to `0`, the request fails with `SW_NOT_SUPPORTED` (`0x6A82`); with `display` equal to `1`, the device shows the path and the extended public key, and it only returns the key if the user approves, failing with `SW_DENY` (`0x6985`) otherwise.

The scan key is needed, as a private key, in order to find the payments. The app never exports private keys: the software wallet cannot obtain the scan key that BIP-0352 derives from the seed, and must use a scan key of its own, as in the `sp(KEY,KEY)` descriptors of [BIP-0392](https://github.com/bitcoin/bips/blob/master/bip-0392.mediawiki). The resulting address is therefore not the one that BIP-0352 derives from the seed. See the limitations below.

## Not supported

- Exporting the scan key. The software wallet must generate the scan key and back it up, in addition to the seed of the device: without the scan key, the user can neither find the silent payment outputs nor compute their tweaks, even though the device holds the spend key.
- Showing a silent payment address on the device. The user cannot verify on the device that an address contains the spend key of the device, nor which scan key it contains: the payments to an address with the spend key of the device and a scan key that the user does not have could be spent with the device, but would never be found.
- Sending to silent payment (`sp1...`) addresses, as specified in [BIP-0375](https://github.com/bitcoin/bips/blob/master/bip-0375.mediawiki), with the proofs of [BIP-0374](https://github.com/bitcoin/bips/blob/master/bip-0374.mediawiki).
- Registered wallet policies (including multisig and miniscript), and the default wallet policies other than BIP-0086 (BIP-0044, BIP-0049 and BIP-0084).
