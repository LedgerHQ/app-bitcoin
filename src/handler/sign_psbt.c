/*****************************************************************************
 *   Ledger App Bitcoin.
 *   (c) 2025, 2026 Ledger SAS.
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

#include "sign_psbt.h"
#include "sign_psbt/bip322_validation.h"
#include "sign_psbt/init_global_state.h"
#include "sign_psbt/preprocess_inputs.h"
#include "sign_psbt/preprocess_outputs.h"
#include "sign_psbt/sign_input.h"

/* Local headers */
#include "bitvector.h"
#include "constants.h"
#include "display.h"
#include "dispatcher.h"
#include "sign_psbt_cache.h"
#include "sw.h"
#include "txhashes.h"

// Defined in the UI layer (display_nbgl.c): the processing-screen text shown while the
// transaction is being loaded.
extern const char GA_LOADING_TRANSACTION[];

// TODO: validate_and_display_transaction and sign_custom_inputs should perhaps not have access
// to the entire sign_psbt_state_t struct, which should be opaque.
// Can we pass a subset of fields? What is needed in derived apps?

__attribute__((weak))  // derived applications must replace this
bool validate_and_display_transaction(
    dispatcher_context_t *dc,
    sign_psbt_state_t *st,
    const uint8_t internal_inputs[static BITVECTOR_REAL_SIZE(MAX_N_INPUTS_CAN_SIGN)],
    const uint8_t internal_outputs[static BITVECTOR_REAL_SIZE(MAX_N_OUTPUTS_CAN_SIGN)]) {
    UNUSED(st), UNUSED(internal_inputs), UNUSED(internal_outputs);

    // if the derived application doesn't implement this, we stop with an error
    PRINTF("Derived applications must implement validate_and_display_transaction\n");
    SEND_SW(dc, SW_NOT_SUPPORTED);
    return false;
}

__attribute__((weak))  // derived applications can replace this
bool sign_custom_inputs(
    dispatcher_context_t *dc,
    sign_psbt_state_t *st,
    tx_hashes_t *tx_hashes,
    const uint8_t internal_inputs[static BITVECTOR_REAL_SIZE(MAX_N_INPUTS_CAN_SIGN)]) {
    UNUSED(dc), UNUSED(st), UNUSED(tx_hashes), UNUSED(internal_inputs);

    return true;
}

static void post_processing_confirm(const sign_psbt_state_t *st,
                                    dispatcher_context_t *dc,
                                    bool success) {
    if (st->bip322.is_message_signing) {
        ui_post_processing_confirm_message(dc, success);
    } else {
        ui_post_processing_confirm_transaction(dc, success);
    }
}

static void sign_psbt(dispatcher_context_t *dc,
                      sign_psbt_state_t *st,
                      sign_psbt_cache_t *cache,
                      signing_state_t *signing_state) {
    // read APDU inputs, initialize global state and read global PSBT map
    if (!init_global_state(dc, st)) return;

    if (st->bip322.is_message_signing) {
        ui_set_processing_screen_text(GA_LOADING_MESSAGE);
    }

    // bitmap to keep track of which inputs are internal
    uint8_t internal_inputs[BITVECTOR_REAL_SIZE(MAX_N_INPUTS_CAN_SIGN)];
    memset(internal_inputs, 0, sizeof(internal_inputs));

    // bitmap to keep track of which inputs are internal
    uint8_t internal_outputs[BITVECTOR_REAL_SIZE(MAX_N_OUTPUTS_CAN_SIGN)];
    memset(internal_outputs, 0, sizeof(internal_outputs));

    /** Inputs verification flow
     *
     *  Go through all the inputs:
     *  - verify the non_witness_utxo
     *  - compute value spent
     *  - detect internal inputs that should be signed, and if there are external inputs or unusual
     * sighashes
     */
    if (!preprocess_inputs(dc, st, cache, internal_inputs)) return;

    /** OUTPUTS VERIFICATION FLOW
     *
     *  For each output, check if it's a change address.
     *  Check if it's an acceptable output.
     */
    if (!preprocess_outputs(dc, st, cache, internal_outputs)) return;

    /** BIP-322 STRUCTURAL VALIDATION
     *
     *  If the PSBT declares itself as a BIP-322 message signing request, enforce the exact
     *  to_sign structure; the PSBT is never reviewed as a transaction once the field is present,
     *  but it shares the same signing flow.
     */
    if (st->bip322.is_message_signing && !validate_bip322_request(dc, st)) return;

    // compute all the tx-wide hashes
    if (!compute_tx_hashes(dc, st, &signing_state->tx_hashes)) {
        return;
    }

    /** TRANSACTION CONFIRMATION
     *
     * Derived apps implement this functionality by replacing the
     * validate_and_display_transaction method. BIP-322 message signing requests are
     * flagged in st->bip322.is_message_signing.
     */
    if (!validate_and_display_transaction(dc, st, internal_inputs, internal_outputs)) return;

    // Signing always takes some time, so we rather not wait before showing the spinner
    ioe_show_processing_screen();

    /** SIGNING FLOW
     *
     * For each internal key expression, and for each internal input, sign using the
     * appropriate algorithm.
     */
    if (!st->has_no_wallet_policy) {
        if (!sign_internal_inputs(dc, st, cache, signing_state, internal_inputs)) {
            post_processing_confirm(st, dc, false);
            return;
        }
    }

    /**
     * For any input that is not internal, it is the responsibility of the
     * derived app to sign it.
     */
    if (!sign_custom_inputs(dc, st, &signing_state->tx_hashes, internal_inputs)) {
        post_processing_confirm(st, dc, false);
        return;
    }

    post_processing_confirm(st, dc, true);

    SEND_SW(dc, SW_OK);
}

void handler_sign_psbt(dispatcher_context_t *dc, uint8_t protocol_version) {
    LOG_PROCESSOR(__FILE__, __LINE__, __func__);

    /* Setting transaction loading information screen */
    ui_set_processing_screen_text(GA_LOADING_TRANSACTION);

    sign_psbt_state_t st;
    memset(&st, 0, sizeof(st));
    st.protocol_version = protocol_version;

    sign_psbt_cache_t cache;
    init_sign_psbt_cache(&cache);

    signing_state_t signing_state;
    memset(&signing_state, 0, sizeof(signing_state));

    sign_psbt(dc, &st, &cache, &signing_state);

    // Leave nothing behind on the stack, whatever the outcome of the signing flow
    explicit_bzero(&st, sizeof(st));
    explicit_bzero(&cache, sizeof(cache));
    explicit_bzero(&signing_state, sizeof(signing_state));
}
