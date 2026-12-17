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

#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "bitvector.h"
#include "constants.h"
#include "dispatcher.h"
#include "sign_psbt.h"
#include "sign_psbt_cache.h"

/**
 * Signs a legacy or SegwitV0 sighash using the ECDSA algorithm, and yields
 * the necessary info for the partial signature.
 *
 * @param[in] dc The dispatcher context
 * @param[in] st The signing state
 * @param[in] input_index The index of the input whose sighash is being signed
 * @param[in] sign_path The BIP32 path of the key being used to sign
 * @param[in] sign_path_len The number of derivation steps of the BIP32 path
 * @param[in] sighash_byte The sighash type byte
 * @param[in,out] sighash 32-byte sighash to sign
 * @return true on success; false on failure (in which case an error status
 *         word has already been sent).
 */
bool __attribute__((noinline)) sign_sighash_ecdsa_and_yield(dispatcher_context_t *dc,
                                                            sign_psbt_state_t *st,
                                                            unsigned int input_index,
                                                            const uint32_t sign_path[],
                                                            size_t sign_path_len,
                                                            uint8_t sighash_byte,
                                                            uint8_t sighash[static 32]);

/**
 * Signs a SegwitV1 (taproot) sighash using BIP-340 Schnorr, and yields the
 * necessary info for the partial signature.
 *
 * @param[in] tweak_data Optional tweak data to be applied after BIP-32
 * derivation. Use a zero-length array for BIP-86/BIP-386, a 32-byte taproot
 * Merkle root for taproot Script path spends, or NULL to sign with an
 * untweaked key (e.g. `rawtr()`).
 * @param[in] sp_tweak NULL, except for an input spending a BIP-352 silent
 * payment output: the 32-byte tweak that is added to the derived key, which is
 * not tweaked as in BIP-341 (tweak_data must be NULL, and expected_pubkey must
 * not).
 * @param[in] expected_pubkey If not NULL, the 32-byte x-only public key that
 * the signing key must correspond to; nothing is signed otherwise.
 * @param[in] tapleaf_hash NULL for keypath spends; the tapleaf hash for
 * tapscript signatures.
 */
bool __attribute__((noinline)) sign_sighash_schnorr_and_yield(dispatcher_context_t *dc,
                                                              sign_psbt_state_t *st,
                                                              unsigned int input_index,
                                                              const uint32_t sign_path[],
                                                              size_t sign_path_len,
                                                              const uint8_t *tweak_data,
                                                              size_t tweak_data_len,
                                                              const uint8_t *sp_tweak,
                                                              const uint8_t *expected_pubkey,
                                                              const uint8_t *tapleaf_hash,
                                                              uint8_t sighash_byte,
                                                              const uint8_t sighash[static 32]);

/**
 * MuSig2 Round 1: produces and yields the public nonces for every internal
 * MuSig2 key expression and every internal input.
 */
bool produce_musig2_pubnonces(
    dispatcher_context_t *dc,
    sign_psbt_state_t *st,
    signing_state_t *signing_state,
    sign_psbt_cache_t *sign_psbt_cache,
    const uint8_t internal_inputs[static BITVECTOR_REAL_SIZE(MAX_N_INPUTS_CAN_SIGN)]);

/**
 * Iterates over all the internal key expressions and all internal inputs,
 * producing the appropriate signature for each (legacy ECDSA, SegwitV0
 * ECDSA, SegwitV1 Schnorr, or MuSig2 partial signature).
 *
 * The internal inputs marked in `sp_inputs` spend silent payment outputs
 * instead: each gets a single SegwitV1 Schnorr signature, which does not
 * depend on the key expressions.
 */
bool sign_transaction(
    dispatcher_context_t *dc,
    sign_psbt_state_t *st,
    sign_psbt_cache_t *sign_psbt_cache,
    signing_state_t *signing_state,
    const uint8_t internal_inputs[static BITVECTOR_REAL_SIZE(MAX_N_INPUTS_CAN_SIGN)],
    const uint8_t sp_inputs[static BITVECTOR_REAL_SIZE(MAX_N_INPUTS_CAN_SIGN)]);
