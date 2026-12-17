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

#pragma once

#include <stdbool.h>

#include "dispatcher.h"
#include "sign_psbt.h"

/**
 * Spending BIP-0352 silent payment outputs, as a Signer of BIP-0376.
 *
 * A silent payment output is a P2TR output whose key is B_spend + tweak * G, where B_spend is the
 * spend public key of the recipient, and the tweak (PSBT_IN_SP_TWEAK) is known to whoever scanned
 * for the payment. It is spent through the key path with the secret key b_spend + tweak, without
 * any BIP-0341 tweak.
 *
 * The spend key is never chosen by the PSBT: it is the key of the device at
 *   m / 352' / coin_type' / account' / 0' / 0
 * for the same account as the wallet policy, which must be the default BIP-86 wallet policy. The
 * outputs of the wallet policy and the silent payment outputs of the account are therefore all
 * P2TR outputs spent through the key path, and can be inputs of the same transaction.
 *
 * See doc/silent_payments.md for the details.
 */

/**
 * The (compressed) BIP-352 spend public key of the account. It is only derived if an input might
 * spend a silent payment output, and at most once while the inputs are preprocessed.
 */
typedef struct {
    bool is_initialized;
    uint8_t pubkey[33];
} sp_spend_pubkey_t;

/**
 * Checks if the input spends a silent payment output of the account, using only public keys.
 *
 * It must only be called after is_in_out_internal() found that the input does not belong to the
 * wallet policy, and once the scriptPubKey of the output being spent is known.
 *
 * @param[in,out] spend_pubkey The spend public key of the account, if it was already derived; it
 * must be zeroed before the first call.
 * @param[out] is_silent_payment Set to true if the input has a PSBT_IN_SP_TWEAK field, and the
 * tweak leads from the spend key of the account to the output being spent. Set to false if that is
 * not proven, or if silent payment outputs can't be spent in this signing flow: the input is then
 * external.
 *
 * @return true on success; false on failure (in which case an error status word has already been
 * sent): the tweak or the spend key can't be obtained, or the input is ours but has a
 * redeemScript.
 */
bool check_silent_payment_input(dispatcher_context_t *dc,
                                const sign_psbt_state_t *st,
                                sp_spend_pubkey_t *spend_pubkey,
                                const input_info_t *input,
                                bool *is_silent_payment);

/**
 * Signs an input that check_silent_payment_input() recognized, and yields the signature in the same
 * way as for a taproot key path spend.
 *
 * The secret key is computed again from the tweak in the PSBT, and nothing is signed unless it is
 * the key of the output being spent.
 *
 * @return true on success; false on failure (in which case an error status word has already been
 * sent).
 */
bool sign_silent_payment_input(dispatcher_context_t *dc,
                               sign_psbt_state_t *st,
                               signing_state_t *signing_state,
                               input_info_t *input,
                               unsigned int cur_input_index);
