/*****************************************************************************
 *   Ledger App Bitcoin.
 *   (c) 2026 Ledger SAS.
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *****************************************************************************/

#include <stdint.h>
#include <string.h>

#include "silent_payments.h"

/* SDK headers */
#include "swap.h"

/* Local headers */
#include "amount_from_psbt.h"
#include "constants.h"
#include "crypto.h"
#include "error_codes.h"
#include "psbt_fields.h"
#include "script.h"
#include "sighash.h"
#include "sign_input.h"
#include "sw.h"
#include "txhashes.h"

// m / 352' / coin_type' / account' / 0' / 0
#define SP_SPEND_KEY_PATH_LEN 5

// The BIP-32 path of the BIP-352 spend key, for the account of the (default) wallet policy.
static void get_spend_key_path(const sign_psbt_state_t *st,
                               uint32_t path[static SP_SPEND_KEY_PATH_LEN]) {
    path[0] = BIP32_FIRST_HARDENED_CHILD + 352;
    path[1] = BIP32_FIRST_HARDENED_CHILD + BIP44_COIN_TYPE;
    path[2] = BIP32_FIRST_HARDENED_CHILD + st->account.bip44_account;
    path[3] = BIP32_FIRST_HARDENED_CHILD + 0;
    path[4] = 0;
}

// Silent payment outputs are only spent together with the default BIP-86 account with the same
// account index, and in a transaction that the user reviews as such on this device.
// All the inputs that we sign are then taproot inputs, as the wallet policy is a taproot one:
// what is checked for those, about the amounts and the sighash types, also holds for these.
static bool can_spend_silent_payments(const sign_psbt_state_t *st) {
#ifdef HAVE_SWAP
    if (G_called_from_swap) {
        return false;
    }
#endif /* HAVE_SWAP */

    return st->account.is_default && st->account.bip44_purpose == 86 &&
           !st->bip322.is_message_signing;
}

bool __attribute__((noinline)) check_silent_payment_input(dispatcher_context_t *dc,
                                                          const sign_psbt_state_t *st,
                                                          sp_spend_pubkey_t *spend_pubkey,
                                                          const input_info_t *input,
                                                          bool *is_silent_payment) {
    *is_silent_payment = false;

    if (!input->has_sp_tweak || !can_spend_silent_payments(st)) {
        return true;
    }

    // has_sp_tweak comes from the committed keys of the input map, therefore the field can't be
    // absent; any outcome other than a well-formed tweak is an error
    uint8_t tweak[32];
    if (PSBT_FIELD_PRESENT != psbt_get_input_sp_tweak(dc, &input->in_out.map, tweak)) {
        PRINTF("Missing or malformed PSBT_IN_SP_TWEAK\n");
        SEND_SW_EC(dc, SW_INCORRECT_DATA, EC_SIGN_PSBT_INVALID_SP_TWEAK);
        return false;
    }

    if (get_script_type(input->in_out.scriptPubKey, input->in_out.scriptPubKey_len) !=
        SCRIPT_TYPE_P2TR) {
        return true;
    }

    if (!spend_pubkey->is_initialized) {
        uint32_t spend_key_path[SP_SPEND_KEY_PATH_LEN];
        get_spend_key_path(st, spend_key_path);
        if (CX_OK != crypto_get_compressed_pubkey_at_path(spend_key_path,
                                                          SP_SPEND_KEY_PATH_LEN,
                                                          spend_pubkey->pubkey,
                                                          NULL)) {
            SEND_SW(dc, SW_BAD_STATE);
            return false;
        }
        spend_pubkey->is_initialized = true;
    }

    // An invalid tweak, or one that leads to a different key, is not an error: as far as we can
    // tell, the output being spent is not ours (it might be a silent payment to someone else).
    // The same holds if the key can't be computed: an input that is not proven to be ours is
    // external, and it is never signed.
    uint8_t output_key[32];
    if (0 > crypto_sp_tweak_pubkey(spend_pubkey->pubkey, tweak, output_key)) {
        return true;
    }

    // a P2TR scriptPubKey is OP_1 <32-byte output key>
    if (memcmp(input->in_out.scriptPubKey + 2, output_key, 32) != 0) {
        return true;
    }

    // The output is ours. As for the other inputs that we sign, a redeemScript must match the
    // scriptPubKey, which is impossible for a P2TR output. Unlike for the inputs of the wallet
    // policy, where this is only found when signing, we fail before the user's approval.
    if (input->has_redeemScript) {
        PRINTF("Unexpected redeemScript for a silent payment input\n");
        SEND_SW_EC(dc, SW_INCORRECT_DATA, EC_SIGN_PSBT_MISMATCHING_REDEEM_SCRIPT);
        return false;
    }

    *is_silent_payment = true;
    return true;
}

bool __attribute__((noinline)) sign_silent_payment_input(dispatcher_context_t *dc,
                                                         sign_psbt_state_t *st,
                                                         signing_state_t *signing_state,
                                                         input_info_t *input,
                                                         unsigned int cur_input_index) {
    LOG_PROCESSOR(__FILE__, __LINE__, __func__);

    // The input was already validated before the user's approval, and the input map is committed
    // to: anything that does not match what we found then is the client misbehaving.
    uint8_t tweak[32];
    if (!input->has_sp_tweak ||
        PSBT_FIELD_PRESENT != psbt_get_input_sp_tweak(dc, &input->in_out.map, tweak)) {
        SEND_SW_EC(dc, SW_INCORRECT_DATA, EC_SIGN_PSBT_INVALID_SP_TWEAK);
        return false;
    }

    if (input->has_sighash_type) {
        if (PSBT_FIELD_PRESENT !=
            psbt_get_input_sighash_type(dc, &input->in_out.map, &input->sighash_type)) {
            PRINTF("Malformed PSBT_IN_SIGHASH_TYPE for input %d\n", cur_input_index);
            SEND_SW(dc, SW_INCORRECT_DATA);
            return false;
        }
    }

    uint64_t amount;  // unused
    if (!input->has_witnessUtxo ||
        0 > get_amount_scriptpubkey_from_psbt_witness(dc,
                                                      &input->in_out.map,
                                                      &amount,
                                                      input->in_out.scriptPubKey,
                                                      &input->in_out.scriptPubKey_len) ||
        get_script_type(input->in_out.scriptPubKey, input->in_out.scriptPubKey_len) !=
            SCRIPT_TYPE_P2TR) {
        SEND_SW(dc, SW_INCORRECT_DATA);
        return false;
    }

    // like any other taproot input, it defaults to SIGHASH_DEFAULT
    uint8_t sighash_byte =
        input->has_sighash_type ? (uint8_t) input->sighash_type : SIGHASH_DEFAULT;

    // key path spend: no tapleaf hash
    uint8_t sighash[32];
    if (!compute_sighash_segwitv1(dc,
                                  st,
                                  &signing_state->tx_hashes,
                                  &input->in_out.map,
                                  cur_input_index,
                                  input->in_out.scriptPubKey,
                                  input->in_out.scriptPubKey_len,
                                  NULL,
                                  sighash_byte,
                                  sighash)) {
        return false;
    }

    uint32_t spend_key_path[SP_SPEND_KEY_PATH_LEN];
    get_spend_key_path(st, spend_key_path);

    // the key of the output is not tweaked as in BIP-341: there is no taproot tweak data
    return sign_sighash_schnorr_and_yield(dc,
                                          st,
                                          cur_input_index,
                                          spend_key_path,
                                          SP_SPEND_KEY_PATH_LEN,
                                          NULL,
                                          0,
                                          tweak,
                                          input->in_out.scriptPubKey + 2,
                                          NULL,
                                          sighash_byte,
                                          sighash);
}
