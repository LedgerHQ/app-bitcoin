/**
 * Unit tests for the functions defined in src/crypto.c.
 */

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <setjmp.h>
#include <cmocka.h>

#include "speculos_bridge.h"
#include "crypto.h"
#include "secp256k1.h"
#include "xpub.h"

/* Helper: decode an xpub string, abort the test on any decoding error. */
static serialized_extended_pubkey_t decode_xpub(const char *str) {
    serialized_extended_pubkey_t out;
    assert_true(xpub_from_base58(str, &out));
    return out;
}

/* ---------------------------------------------------------------- */
/* bip32_CKDpub                                                     */
/*                                                                  */
/* Test vectors come from BIP32 Test Vector 2 (m and m/0).          */
/*   https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki */
/* ---------------------------------------------------------------- */

// clang-format off
static const char tv2_m_xpub[] = "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB";

static const char tv2_m_0_xpub[] = "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH";
// clang-format on

static void test_bip32_CKDpub_tv2_m_to_m0(void **state) {
    (void) state;

    serialized_extended_pubkey_t parent = decode_xpub(tv2_m_xpub);
    serialized_extended_pubkey_t expected = decode_xpub(tv2_m_0_xpub);

    serialized_extended_pubkey_t child = {0};
    uint8_t tweak[32];

    int ret = bip32_CKDpub(&parent, 0, &child, tweak);
    assert_int_equal(ret, 0);
    assert_memory_equal(&child, &expected, sizeof(child));
}

static void test_bip32_CKDpub_in_place(void **state) {
    (void) state;

    /* child == parent must be allowed per the docstring. */
    serialized_extended_pubkey_t buf = decode_xpub(tv2_m_xpub);
    serialized_extended_pubkey_t expected = decode_xpub(tv2_m_0_xpub);

    int ret = bip32_CKDpub(&buf, 0, &buf, NULL);
    assert_int_equal(ret, 0);
    assert_memory_equal(&buf, &expected, sizeof(buf));
}

static void test_bip32_CKDpub_rejects_hardened(void **state) {
    (void) state;

    serialized_extended_pubkey_t parent = decode_xpub(tv2_m_xpub);
    serialized_extended_pubkey_t child = {0};
    /* 0x80000000 is the first hardened index. */
    int ret = bip32_CKDpub(&parent, 0x80000000u, &child, NULL);
    assert_int_equal(ret, -1);
}

static void test_bip32_CKDpub_rejects_max_depth(void **state) {
    (void) state;

    serialized_extended_pubkey_t parent = decode_xpub(tv2_m_xpub);
    parent.depth = 255;
    serialized_extended_pubkey_t child = {0};

    int ret = bip32_CKDpub(&parent, 0, &child, NULL);
    assert_int_equal(ret, -1);
}

/* ---------------------------------------------------------------- */
/* crypto_ripemd160                                                 */
/* ---------------------------------------------------------------- */

static void test_crypto_ripemd160_empty(void **state) {
    (void) state;
    /* Standard RIPEMD-160 test vector for the empty input. */
    static const uint8_t expected[20] = {
        0x9c, 0x11, 0x85, 0xa5, 0xc5, 0xe9, 0xfc, 0x54, 0x61, 0x28,
        0x08, 0x97, 0x7e, 0xe8, 0xf5, 0x48, 0xb2, 0x25, 0x8d, 0x31,
    };
    uint8_t out[20];
    crypto_ripemd160((const uint8_t *) "", 0, out);
    assert_memory_equal(out, expected, 20);
}

static void test_crypto_ripemd160_abc(void **state) {
    (void) state;
    /* RIPEMD-160 of "abc". */
    static const uint8_t expected[20] = {
        0x8e, 0xb2, 0x08, 0xf7, 0xe0, 0x5d, 0x98, 0x7a, 0x9b, 0x04,
        0x4a, 0x8e, 0x98, 0xc6, 0xb0, 0x87, 0xf1, 0x5a, 0x0b, 0xfc,
    };
    uint8_t out[20];
    crypto_ripemd160((const uint8_t *) "abc", 3, out);
    assert_memory_equal(out, expected, 20);
}

static void test_crypto_ripemd160_1000_a(void **state) {
    (void) state;
    /* RIPEMD-160 of 1000 repetitions of 'a' — exercises multi-block input. */
    static const uint8_t expected[20] = {
        0xaa, 0x69, 0xde, 0xee, 0x9a, 0x89, 0x22, 0xe9, 0x2f, 0x81,
        0x05, 0xe0, 0x07, 0xf7, 0x61, 0x10, 0xf3, 0x81, 0xe9, 0xcf,
    };
    uint8_t input[1000];
    memset(input, 'a', sizeof(input));
    uint8_t out[20];
    crypto_ripemd160(input, sizeof(input), out);
    assert_memory_equal(out, expected, 20);
}

/* ---------------------------------------------------------------- */
/* crypto_hash160                                                   */
/* ---------------------------------------------------------------- */

static void test_crypto_hash160_empty(void **state) {
    (void) state;
    /* RIPEMD160(SHA256("")) */
    static const uint8_t expected[20] = {
        0xb4, 0x72, 0xa2, 0x66, 0xd0, 0xbd, 0x89, 0xc1, 0x37, 0x06,
        0xa4, 0x13, 0x2c, 0xcf, 0xb1, 0x6f, 0x7c, 0x3b, 0x9f, 0xcb,
    };
    uint8_t out[20];
    crypto_hash160((const uint8_t *) "", 0, out);
    assert_memory_equal(out, expected, 20);
}

static void test_crypto_hash160_abc(void **state) {
    (void) state;
    /* RIPEMD160(SHA256("abc")) */
    static const uint8_t expected[20] = {
        0xbb, 0x1b, 0xe9, 0x8c, 0x14, 0x24, 0x44, 0xd7, 0xa5, 0x6a,
        0xa3, 0x98, 0x1c, 0x39, 0x42, 0xa9, 0x78, 0xe4, 0xdc, 0x33,
    };
    uint8_t out[20];
    crypto_hash160((const uint8_t *) "abc", 3, out);
    assert_memory_equal(out, expected, 20);
}

static void test_crypto_hash160_secp256k1_generator(void **state) {
    (void) state;
    /* HASH160 of the uncompressed secp256k1 generator point (04 || Gx || Gy).
     * Sanity check that bitcoin-style HASH160 of a pubkey works as expected. */
    static const uint8_t G_uncompressed[65] = {
        0x04, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95,
        0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59,
        0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98, 0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3,
        0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11, 0x08, 0xa8, 0xfd, 0x17, 0xb4,
        0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f, 0xfb, 0x10, 0xd4, 0xb8,
    };
    static const uint8_t expected[20] = {
        0x91, 0xb2, 0x4b, 0xf9, 0xf5, 0x28, 0x85, 0x32, 0x96, 0x0a,
        0xc6, 0x87, 0xab, 0xb0, 0x35, 0x12, 0x7b, 0x1d, 0x28, 0xa5,
    };
    uint8_t out[20];
    crypto_hash160(G_uncompressed, sizeof(G_uncompressed), out);
    assert_memory_equal(out, expected, 20);
}

/* ---------------------------------------------------------------- */
/* crypto_get_compressed_pubkey                                     */
/* ---------------------------------------------------------------- */

// clang-format off
static const uint8_t uncompressed_key_02[] = {
    0x04,
    0xee,0x86,0x08,0x20,0x7e,0x21,0x02,0x84,0x26,0xf6,0x9e,0x76,0x44,0x7d,0x7e,0x3d,
    0x5e,0x07,0x70,0x49,0xf5,0xe6,0x83,0xc3,0x13,0x6c,0x23,0x14,0x76,0x2a,0x47,0x18,
    0xb4,0x5f,0x52,0x24,0xb0,0x5e,0xbb,0xad,0x09,0xf4,0x35,0x94,0xb7,0xbd,0x8d,0xc0,
    0xef,0xf4,0x51,0x9a,0x07,0xcb,0xab,0x37,0xec,0xc6,0x6e,0x00,0x01,0xab,0x95,0x9a  // even
};
static const uint8_t compressed_key_02[] = {
    0x02,
    0xee,0x86,0x08,0x20,0x7e,0x21,0x02,0x84,0x26,0xf6,0x9e,0x76,0x44,0x7d,0x7e,0x3d,
    0x5e,0x07,0x70,0x49,0xf5,0xe6,0x83,0xc3,0x13,0x6c,0x23,0x14,0x76,0x2a,0x47,0x18
};

static const uint8_t uncompressed_key_03[] = {
    0x04,
    0xdf,0x94,0x6e,0x0b,0x3f,0x6a,0xd7,0xf3,0x55,0x6b,0x53,0x71,0x62,0xf3,0x9f,0x07,
    0xfa,0x04,0x60,0x63,0x41,0x26,0x5f,0xe9,0x95,0xf3,0xfa,0x51,0x1f,0x7f,0xc2,0x13,
    0x1d,0x5e,0x56,0x4f,0xc5,0x1b,0x4f,0xb9,0x1a,0x83,0x67,0x73,0x3b,0x97,0xc7,0x6a,
    0x5c,0x99,0x70,0x5d,0x7e,0x99,0x12,0x59,0xb7,0x9d,0x8c,0xa3,0x65,0x35,0x09,0xcb // odd
};
static const uint8_t compressed_key_03[] = {
    0x03,
    0xdf,0x94,0x6e,0x0b,0x3f,0x6a,0xd7,0xf3,0x55,0x6b,0x53,0x71,0x62,0xf3,0x9f,0x07,
    0xfa,0x04,0x60,0x63,0x41,0x26,0x5f,0xe9,0x95,0xf3,0xfa,0x51,0x1f,0x7f,0xc2,0x13
};

static const uint8_t uncompressed_key_invalid[] = {
    0x05, // does not start with 0x04; invalid
    0xdf,0x94,0x6e,0x0b,0x3f,0x6a,0xd7,0xf3,0x55,0x6b,0x53,0x71,0x62,0xf3,0x9f,0x07,
    0xfa,0x04,0x60,0x63,0x41,0x26,0x5f,0xe9,0x95,0xf3,0xfa,0x51,0x1f,0x7f,0xc2,0x13,
    0x1d,0x5e,0x56,0x4f,0xc5,0x1b,0x4f,0xb9,0x1a,0x83,0x67,0x73,0x3b,0x97,0xc7,0x6a,
    0x5c,0x99,0x70,0x5d,0x7e,0x99,0x12,0x59,0xb7,0x9d,0x8c,0xa3,0x65,0x35,0x09,0xcb // odd
};
// clang-format on

static void test_crypto_get_compressed_pubkey_02(void **state) {
    (void) state;

    uint8_t key_in[65], key_out[33];
    memcpy(key_in, uncompressed_key_02, 65);
    int ret = crypto_get_compressed_pubkey(key_in, key_out);

    assert_int_equal(ret, 0);

    assert_memory_equal(key_out, compressed_key_02, 33);
    assert_memory_equal(key_in, uncompressed_key_02, 65);
}

static void test_crypto_get_compressed_pubkey_03(void **state) {
    (void) state;

    uint8_t key_in[65], key_out[33];
    memcpy(key_in, uncompressed_key_03, 65);
    int ret = crypto_get_compressed_pubkey(key_in, key_out);

    assert_int_equal(ret, 0);

    assert_memory_equal(key_out, compressed_key_03, 33);
    assert_memory_equal(key_in, uncompressed_key_03, 65);
}

// Test that it also works if key_out == key_in
static void test_crypto_get_compressed_pubkey_in_place(void **state) {
    (void) state;

    uint8_t key_in_out[65];
    memcpy(key_in_out, uncompressed_key_02, 65);
    int ret = crypto_get_compressed_pubkey(key_in_out, key_in_out);

    assert_int_equal(ret, 0);

    assert_memory_equal(key_in_out, compressed_key_02, 33);
}

static void test_crypto_get_compressed_pubkey_invalid(void **state) {
    (void) state;

    uint8_t key_in[65], key_out[33];
    memcpy(key_in, uncompressed_key_invalid, 65);
    int ret = crypto_get_compressed_pubkey(key_in, key_out);

    assert_int_equal(ret, -1);
}

/* ---------------------------------------------------------------- */
/* crypto_get_uncompressed_pubkey                                   */
/*                                                                  */
/* Reuses the key pairs defined for crypto_get_compressed_pubkey.   */
/* ---------------------------------------------------------------- */

static void test_crypto_get_uncompressed_pubkey_02(void **state) {
    (void) state;

    uint8_t key_in[33], key_out[65];
    memcpy(key_in, compressed_key_02, 33);
    int ret = crypto_get_uncompressed_pubkey(key_in, key_out);

    assert_int_equal(ret, 0);

    assert_memory_equal(key_out, uncompressed_key_02, 65);
    assert_memory_equal(key_in, compressed_key_02, 33);
}

static void test_crypto_get_uncompressed_pubkey_03(void **state) {
    (void) state;

    uint8_t key_in[33], key_out[65];
    memcpy(key_in, compressed_key_03, 33);
    int ret = crypto_get_uncompressed_pubkey(key_in, key_out);

    assert_int_equal(ret, 0);

    assert_memory_equal(key_out, uncompressed_key_03, 65);
    assert_memory_equal(key_in, compressed_key_03, 33);
}

// Test that it also works if out == compressed_key
static void test_crypto_get_uncompressed_pubkey_in_place(void **state) {
    (void) state;

    uint8_t key_in_out[65];
    memcpy(key_in_out, compressed_key_02, 33);
    int ret = crypto_get_uncompressed_pubkey(key_in_out, key_in_out);

    assert_int_equal(ret, 0);

    assert_memory_equal(key_in_out, uncompressed_key_02, 65);
}

static void test_crypto_get_uncompressed_pubkey_invalid_prefix(void **state) {
    (void) state;

    uint8_t key_in[33], key_out[65];
    memcpy(key_in, compressed_key_02, 33);
    key_in[0] = 0x04;  // only 0x02 and 0x03 are valid prefixes

    assert_int_equal(crypto_get_uncompressed_pubkey(key_in, key_out), -1);
}

static void test_crypto_get_uncompressed_pubkey_not_on_curve(void **state) {
    (void) state;

    /* x = 5: with secp256k1's b=7, y^2 = 5^3 + 7 = 132 is not a quadratic
     * residue mod p, so no point with this x exists. */
    uint8_t key_in[33] = {0};
    uint8_t key_out[65];
    key_in[0] = 0x02;
    key_in[32] = 5;

    assert_int_equal(crypto_get_uncompressed_pubkey(key_in, key_out), -1);

    /* Same x, with the other prefix. */
    key_in[0] = 0x03;
    assert_int_equal(crypto_get_uncompressed_pubkey(key_in, key_out), -1);
}

static void test_crypto_get_uncompressed_pubkey_x_not_in_field(void **state) {
    (void) state;

    /* x must be strictly smaller than the field order p. */
    static const uint8_t p[32] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f,
    };

    uint8_t key_in[33], key_out[65];
    key_in[0] = 0x02;

    memcpy(key_in + 1, p, 32);  // x == p
    assert_int_equal(crypto_get_uncompressed_pubkey(key_in, key_out), -1);

    memset(key_in + 1, 0xff, 32);  // x > p
    assert_int_equal(crypto_get_uncompressed_pubkey(key_in, key_out), -1);
}

/* ---------------------------------------------------------------- */
/* crypto_get_checksum                                              */
/* ---------------------------------------------------------------- */

static void test_crypto_get_checksum_empty(void **state) {
    (void) state;
    /* First 4 bytes of SHA256(SHA256("")). */
    static const uint8_t expected[4] = {0x5d, 0xf6, 0xe0, 0xe2};
    uint8_t out[4];
    crypto_get_checksum((const uint8_t *) "", 0, out);
    assert_memory_equal(out, expected, 4);
}

static void test_crypto_get_checksum_hello(void **state) {
    (void) state;
    /* First 4 bytes of SHA256(SHA256("hello")). */
    static const uint8_t expected[4] = {0x95, 0x95, 0xc9, 0xdf};
    uint8_t out[4];
    crypto_get_checksum((const uint8_t *) "hello", 5, out);
    assert_memory_equal(out, expected, 4);
}

/* ---------------------------------------------------------------- */
/* crypto_get_compressed_pubkey_at_path                             */
/*                                                                  */
/* Expected xpubs are precomputed from the BIP32 master seed used   */
/* by speculos when no SPECULOS_SEED override is set (the speculos  */
/* default test seed, mirrored in libs/speculos_bridge.c).          */
/* ---------------------------------------------------------------- */

#define BIP32_HARDENED 0x80000000u

/* Decode the expected xpub and assert that the speculos-backed
 * derivation produces the same compressed pubkey and chain code. */
static void check_pubkey_at_path(const uint32_t *path,
                                 size_t path_len,
                                 const char *expected_xpub,
                                 bool with_chain_code) {
    if (path_len > 255) {
        fail_msg("path_len must fit in a uint8_t");
    }

    serialized_extended_pubkey_t expected = decode_xpub(expected_xpub);

    uint8_t pubkey[33];
    uint8_t chain[32];
    cx_err_t err = crypto_get_compressed_pubkey_at_path(path,
                                                        path_len,
                                                        pubkey,
                                                        with_chain_code ? chain : NULL);

    assert_int_equal(err, CX_OK);
    assert_memory_equal(pubkey, expected.compressed_pubkey, 33);
    if (with_chain_code) {
        assert_memory_equal(chain, expected.chain_code, 32);
    }
}

static void test_crypto_get_compressed_pubkey_at_path_master(void **state) {
    (void) state;
    /* m — passes a non-NULL but empty path. speculos rejects NULL path
     * with an exception regardless of length; this matches what real
     * app callers do. */
    static const uint32_t path[1] = {0};
    // clang-format off
    static const char xpub[] = "xpub661MyMwAqRbcGtJ6aNMHg7WyD3FoeAUoeoQ2SnqsqjgPaeL8KML8nDLH2c6cFk1EhVDzaFSCDgtLSua2dW7k7Z8hYvbXDRgHmr32jBV1S12";
    // clang-format on
    check_pubkey_at_path(path, 0, xpub, true);
}

static void test_crypto_get_compressed_pubkey_at_path_unhardened(void **state) {
    (void) state;
    /* m/0 */
    static const uint32_t path[] = {0};
    // clang-format off
    static const char xpub[] = "xpub69hEPYcyraCnMhNKGGNy4tgCorxg8HhVkCfMHjf7N769AzVqu94hakMtZGuNANFda6qLfHNZ9mLQewRg9zbp2S9QRyyPkHSht1Ua8dKZzJQ";
    // clang-format on
    check_pubkey_at_path(path, 1, xpub, true);
}

static void test_crypto_get_compressed_pubkey_at_path_bip44_account(void **state) {
    (void) state;
    /* m/44'/0'/0' — BIP44 Bitcoin mainnet account 0 */
    static const uint32_t path[] = {BIP32_HARDENED | 44, BIP32_HARDENED | 0, BIP32_HARDENED | 0};
    // clang-format off
    static const char xpub[] = "xpub6Cak8u8nU1evR4eMoz5UX12bU9Ws5RjEgq2Kq1RKZrsEQF6Cvecoyr19ZYRikWoJo16SXeft5fhkzbXcmuPfCzQKKB9RDPWT8XnUM62ieB9";
    // clang-format on
    check_pubkey_at_path(path, 3, xpub, false);
}

static void test_crypto_get_compressed_pubkey_at_path_bip44_first_address(void **state) {
    (void) state;
    /* m/44'/0'/0'/0/0 — first receive address of the first BIP44 account.
     * Also exercises chain_code == NULL. */
    static const uint32_t path[] = {BIP32_HARDENED | 44,
                                    BIP32_HARDENED | 0,
                                    BIP32_HARDENED | 0,
                                    0,
                                    0};
    // clang-format off
    static const char xpub[] = "xpub6GnNWkuKTn5pBczcx8fvSS37i42kfZkoTZo9y7gZeEmv1JZYH1DLmmYL36oJDSnJwcPaGX1Y7ZW2gtR1VPkLG6ce6XizxeSq3iV6vyw6p7X";
    // clang-format on
    check_pubkey_at_path(path, 5, xpub, false);
}

/* ---------------------------------------------------------------- */
/* crypto_get_key_fingerprint                                       */
/* ---------------------------------------------------------------- */

static void test_crypto_get_key_fingerprint_bip32_tv2_m0(void **state) {
    (void) state;
    /* Fingerprint of the m/0 pubkey from BIP32 Test Vector 2. The
     * fingerprint is the big-endian first 4 bytes of HASH160(pubkey). */
    serialized_extended_pubkey_t xpub = decode_xpub(tv2_m_0_xpub);
    assert_int_equal(crypto_get_key_fingerprint(xpub.compressed_pubkey),
                     0x5a61ff8eu);
}

/* ---------------------------------------------------------------- */
/* crypto_get_master_key_fingerprint                                */
/* ---------------------------------------------------------------- */

static void test_crypto_get_master_key_fingerprint(void **state) {
    (void) state;
    /* Master fingerprint for the speculos default test seed. */
    assert_int_equal(crypto_get_master_key_fingerprint(), 0xf5acc2fdu);
}

/* ---------------------------------------------------------------- */
/* crypto_derive_symmetric_key                                      */
/*                                                                  */
/* SLIP-0021 derivation against the speculos default test seed.     */
/* ---------------------------------------------------------------- */

static void test_crypto_derive_symmetric_key_slip21(void **state) {
    (void) state;
    /* SLIP-0021 labels must start with a 0x00 byte. */
    static const char label[] = "\x00LEDGER-Wallet policy";
    static const uint8_t expected[32] = {
        0x74, 0x63, 0xd6, 0xd1, 0xa8, 0x2f, 0x46, 0x47,
        0xea, 0xd0, 0x48, 0xc6, 0x25, 0xae, 0x0c, 0x27,
        0xfe, 0x40, 0xb6, 0xd0, 0xd5, 0xf2, 0xd2, 0x41,
        0x04, 0x00, 0x9a, 0xe9, 0xd3, 0xb7, 0x96, 0x3c,
    };
    uint8_t key[32];
    assert_true(crypto_derive_symmetric_key(label, sizeof(label) - 1, key));
    assert_memory_equal(key, expected, 32);
}

static void test_crypto_derive_symmetric_key_label_too_long(void **state) {
    (void) state;
    /* The implementation rejects labels longer than 32 bytes. */
    uint8_t long_label[33] = {0};
    uint8_t key[32];
    assert_false(crypto_derive_symmetric_key((const char *) long_label,
                                             sizeof(long_label), key));
}

/* ---------------------------------------------------------------- */
/* get_extended_pubkey_at_path                                      */
/*                                                                  */
/* Same expected xpubs as the crypto_get_compressed_pubkey_at_path  */
/* tests, but here the full struct (version/depth/parent_fp/child   */
/* /chain/pubkey) is compared.                                      */
/* ---------------------------------------------------------------- */

#define BIP32_MAINNET_PUBKEY_VERSION 0x0488B21Eu

static void check_extended_pubkey_at_path(const uint32_t *path,
                                          uint8_t path_len,
                                          const char *expected_xpub) {
    serialized_extended_pubkey_t expected = decode_xpub(expected_xpub);
    serialized_extended_pubkey_t out = {0};

    cx_err_t err = get_extended_pubkey_at_path(path, path_len,
                                               BIP32_MAINNET_PUBKEY_VERSION,
                                               &out);
    assert_int_equal(err, CX_OK);
    assert_memory_equal(&out, &expected, sizeof(out));
}

static void test_get_extended_pubkey_at_path_master(void **state) {
    (void) state;
    static const uint32_t path[1] = {0};
    // clang-format off
    static const char xpub[] = "xpub661MyMwAqRbcGtJ6aNMHg7WyD3FoeAUoeoQ2SnqsqjgPaeL8KML8nDLH2c6cFk1EhVDzaFSCDgtLSua2dW7k7Z8hYvbXDRgHmr32jBV1S12";
    // clang-format on
    check_extended_pubkey_at_path(path, 0, xpub);
}

static void test_get_extended_pubkey_at_path_unhardened(void **state) {
    (void) state;
    /* m/0 — covers the bip32_path_len == 1 branch (parent is the master). */
    static const uint32_t path[] = {0};
    // clang-format off
    static const char xpub[] = "xpub69hEPYcyraCnMhNKGGNy4tgCorxg8HhVkCfMHjf7N769AzVqu94hakMtZGuNANFda6qLfHNZ9mLQewRg9zbp2S9QRyyPkHSht1Ua8dKZzJQ";
    // clang-format on
    check_extended_pubkey_at_path(path, 1, xpub);
}

static void test_get_extended_pubkey_at_path_bip44_account(void **state) {
    (void) state;
    /* m/44'/0'/0' — covers the bip32_path_len > 1 branch (parent is derived). */
    static const uint32_t path[] = {BIP32_HARDENED | 44, BIP32_HARDENED | 0, BIP32_HARDENED | 0};
    // clang-format off
    static const char xpub[] = "xpub6Cak8u8nU1evR4eMoz5UX12bU9Ws5RjEgq2Kq1RKZrsEQF6Cvecoyr19ZYRikWoJo16SXeft5fhkzbXcmuPfCzQKKB9RDPWT8XnUM62ieB9";
    // clang-format on
    check_extended_pubkey_at_path(path, 3, xpub);
}

/* ---------------------------------------------------------------- */
/* base58_encode_address                                            */
/* ---------------------------------------------------------------- */

/* HASH160 of Satoshi's genesis-coinbase pubkey. The Bitcoin mainnet
 * P2PKH address encoded from this is the well-known
 * "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa". */
static const uint8_t genesis_hash160[20] = {
    0x62, 0xe9, 0x07, 0xb1, 0x5c, 0xbf, 0x27, 0xd5, 0x42, 0x53,
    0x99, 0xeb, 0xf6, 0xf0, 0xfb, 0x50, 0xeb, 0xb8, 0x8f, 0x18,
};

static void test_base58_encode_address_p2pkh_mainnet(void **state) {
    (void) state;
    static const char expected[] = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
    char out[64] = {0};
    int n = base58_encode_address(genesis_hash160, 0x00, out, sizeof(out));
    assert_int_equal(n, (int) (sizeof(expected) - 1));
    assert_memory_equal(out, expected, sizeof(expected) - 1);
}

static void test_base58_encode_address_p2pkh_testnet(void **state) {
    (void) state;
    static const char expected[] = "mpXwg4jMtRhuSpVq4xS3HFHmCmWp9NyGKt";
    char out[64] = {0};
    int n = base58_encode_address(genesis_hash160, 0x6f, out, sizeof(out));
    assert_int_equal(n, (int) (sizeof(expected) - 1));
    assert_memory_equal(out, expected, sizeof(expected) - 1);
}

static void test_base58_encode_address_two_byte_version(void **state) {
    (void) state;
    /* Versions < 65536 are written as 2 big-endian bytes. */
    static const char expected[] = "4CFVTJxkugPRgs6A4cNgGX1HKrpS2DJd3HW";
    char out[64] = {0};
    int n = base58_encode_address(genesis_hash160, 460, out, sizeof(out));
    assert_int_equal(n, (int) (sizeof(expected) - 1));
    assert_memory_equal(out, expected, sizeof(expected) - 1);
}

static void test_base58_encode_address_four_byte_version(void **state) {
    (void) state;
    /* Versions >= 65536 are written as 4 big-endian bytes. */
    static const char expected[] = "3HqbfPDaGJjZTNGpbNfenRnTRFdUBPa3T72meJW";
    char out[64] = {0};
    int n = base58_encode_address(genesis_hash160, 0xDEADBEEFu, out, sizeof(out));
    assert_int_equal(n, (int) (sizeof(expected) - 1));
    assert_memory_equal(out, expected, sizeof(expected) - 1);
}

/* ---------------------------------------------------------------- */
/* crypto_ecdsa_sign_sha256_hash_with_key                           */
/*                                                                  */
/* Signs SHA256("hello") with the private key derived at            */
/* m/44'/0'/0'/0/0 against the speculos default seed. ECDSA over    */
/* secp256k1 with RFC6979 is deterministic, so the expected DER     */
/* signature is precomputed and asserted byte-for-byte.             */
/* ---------------------------------------------------------------- */

static void test_crypto_ecdsa_sign_sha256_hash_with_key_known_vector(void **state) {
    (void) state;
    /* SHA256("hello"). */
    static const uint8_t hash[32] = {
        0x2c, 0xf2, 0x4d, 0xba, 0x5f, 0xb0, 0xa3, 0x0e, 0x26, 0xe8,
        0x3b, 0x2a, 0xc5, 0xb9, 0xe2, 0x9e, 0x1b, 0x16, 0x1e, 0x5c,
        0x1f, 0xa7, 0x42, 0x5e, 0x73, 0x04, 0x33, 0x62, 0x93, 0x8b,
        0x98, 0x24,
    };
    static const uint32_t path[] = {
        BIP32_HARDENED | 44, BIP32_HARDENED | 0, BIP32_HARDENED | 0, 0, 0};

    /* Expected DER signature: the deterministic RFC6979 output the
     * device produces for (privkey @ m/44'/0'/0'/0/0, SHA256("hello")).
     * Captured directly from speculos and pinned here to catch any
     * future regression in the sign code path. */
    static const uint8_t expected_sig[] = {
        0x30, 0x45, 0x02, 0x21, 0x00, 0xc4, 0x44, 0xd1, 0xf2, 0x19, 0x1c, 0xa8,
        0x71, 0x39, 0xf7, 0x8f, 0x4f, 0x24, 0x1e, 0x42, 0x75, 0x96, 0xd0, 0x03,
        0x17, 0xd1, 0x2a, 0x49, 0xf7, 0xcb, 0x38, 0xb1, 0xd6, 0x13, 0xcd, 0x65,
        0x67, 0x02, 0x20, 0x1c, 0x51, 0x5c, 0x5e, 0x78, 0x84, 0x67, 0x31, 0x93,
        0x18, 0xaa, 0x33, 0xe0, 0x2c, 0x0d, 0x97, 0x4e, 0x33, 0x06, 0x47, 0x10,
        0x55, 0xc8, 0xbc, 0x56, 0xc4, 0x0a, 0x00, 0x03, 0x4b, 0x0a, 0x8c,
    };
    /* The compressed pubkey at the same path (also tested separately by
     * test_crypto_get_compressed_pubkey_at_path_bip44_first_address). */
    static const uint8_t expected_pubkey[33] = {
        0x03, 0x42, 0x51, 0x35, 0x8d, 0xa2, 0x06, 0xb3, 0xd5, 0x49, 0xf5,
        0xc5, 0x38, 0xa7, 0xbc, 0x46, 0x64, 0x27, 0xee, 0x81, 0x09, 0x9a,
        0xa8, 0xb4, 0x0d, 0xd0, 0xf5, 0xd4, 0xbf, 0xac, 0x5f, 0x5f, 0x15,
    };

    uint8_t sig[MAX_DER_SIG_LEN];
    uint8_t pubkey[33];
    uint32_t info = 0;

    int sig_len = crypto_ecdsa_sign_sha256_hash_with_key(
        path, sizeof(path) / sizeof(*path), hash, pubkey, sig, &info);
    assert_int_equal(sig_len, (int) sizeof(expected_sig));
    assert_memory_equal(sig, expected_sig, sizeof(expected_sig));
    assert_memory_equal(pubkey, expected_pubkey, 33);
}

static void test_crypto_ecdsa_sign_sha256_hash_with_key_no_optional_outputs(
    void **state) {
    (void) state;
    /* pubkey and info are documented as optional. */
    static const uint8_t hash[32] = {0};
    static const uint32_t path[] = {BIP32_HARDENED | 44,
                                    BIP32_HARDENED | 0,
                                    BIP32_HARDENED | 0,
                                    0,
                                    0};

    uint8_t sig[MAX_DER_SIG_LEN];
    int sig_len = crypto_ecdsa_sign_sha256_hash_with_key(
        path, sizeof(path) / sizeof(*path), hash, NULL, sig, NULL);
    assert_true(sig_len > 0);
    assert_true(sig_len <= MAX_DER_SIG_LEN);
}

/* ---------------------------------------------------------------- */
/* crypto_tr_* (BIP-340/BIP-341 helpers)                            */
/*                                                                  */
/* Test vectors verified against test_utils/taproot.py.             */
/*                                                                  */
/* ---------------------------------------------------------------- */

static void test_crypto_tr_tagged_hash_init_custom_tag(void **state) {
    (void) state;
    /* tagged_hash("TestTag", "hello" || "world") */
    static const uint8_t tag[] = "TestTag";
    static const uint8_t expected[32] = {
        0x81, 0x13, 0xad, 0xac, 0x16, 0x04, 0xa6, 0xd0, 0x74, 0x0c,
        0x15, 0x9f, 0xc4, 0xcf, 0x2b, 0xbe, 0x54, 0xc8, 0x10, 0x34,
        0x19, 0x35, 0x10, 0x54, 0xbe, 0x4e, 0x77, 0xe4, 0xaf, 0x80,
        0x20, 0xd9,
    };

    cx_sha256_t ctx;
    crypto_tr_tagged_hash_init(&ctx, tag, sizeof(tag) - 1);
    assert_int_equal(crypto_hash_update(&ctx.header, "hello", 5), 0);
    assert_int_equal(crypto_hash_update(&ctx.header, "world", 5), 0);
    uint8_t out[32];
    assert_int_equal(crypto_hash_digest(&ctx.header, out, sizeof(out)), 0);
    assert_memory_equal(out, expected, 32);
}

static void test_crypto_tr_tapleaf_hash_init(void **state) {
    (void) state;
    /* tagged_hash("TapLeaf", "abc") */
    static const uint8_t expected[32] = {
        0x83, 0xa5, 0x63, 0x08, 0xa9, 0xc5, 0x6f, 0x46, 0x7e, 0x8d,
        0xf2, 0x93, 0xda, 0x5a, 0xe5, 0xfd, 0xbc, 0x85, 0xb8, 0x71,
        0x95, 0x2a, 0x83, 0xc4, 0xbf, 0x05, 0x75, 0xee, 0x94, 0x8e,
        0xc2, 0x30,
    };

    cx_sha256_t ctx;
    crypto_tr_tapleaf_hash_init(&ctx);
    assert_int_equal(crypto_hash_update(&ctx.header, "abc", 3), 0);
    uint8_t out[32];
    assert_int_equal(crypto_hash_digest(&ctx.header, out, sizeof(out)), 0);
    assert_memory_equal(out, expected, 32);
}

static void test_crypto_tr_lift_x_secp256k1_generator(void **state) {
    (void) state;
    /* lift_x of the secp256k1 generator's x-only coordinate produces
     * the (even-y) generator point itself, in uncompressed form. */
    static const uint8_t Gx[32] = {
        0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62,
        0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce,
        0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
    };
    static const uint8_t expected[65] = {
        0x04,
        0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95,
        0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
        0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
        0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc,
        0x0e, 0x11, 0x08, 0xa8, 0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19,
        0x9c, 0x47, 0xd0, 0x8f, 0xfb, 0x10, 0xd4, 0xb8,
    };
    uint8_t out[65];
    assert_int_equal(crypto_tr_lift_x(Gx, out), 0);
    assert_memory_equal(out, expected, 65);
}

static void test_crypto_tr_lift_x_not_on_curve(void **state) {
    (void) state;
    /* x = 5: with secp256k1's b=7, y^2 = 5^3 + 7 = 132 is not a
     * quadratic residue mod p, so no point with this x exists. */
    static const uint8_t x_invalid[32] = {0};
    uint8_t x_with_5[32] = {0};
    x_with_5[31] = 5;
    uint8_t out[65];
    assert_int_equal(crypto_tr_lift_x(x_with_5, out), -1);
    /* Sanity: zero-init not_on_curve too */
    (void) x_invalid;
}

static void test_crypto_tr_lift_x_not_in_field(void **state) {
    (void) state;
    /* x must be strictly smaller than the field size p. x = p + 1 is
     * congruent to 1, which is the x-coordinate of a point on the curve
     * (1^3 + 7 = 8 is a quadratic residue mod p), so this checks that the
     * input is not silently reduced modulo p. */
    static const uint8_t p[32] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f,
    };
    uint8_t x[32], out[65];

    uint8_t one[32] = {0};
    one[31] = 1;
    assert_int_equal(crypto_tr_lift_x(one, out), 0);  // x = 1 is valid

    memcpy(x, p, 32);  // x == p
    assert_int_equal(crypto_tr_lift_x(x, out), -1);

    x[31] = 0x30;  // x == p + 1
    assert_int_equal(crypto_tr_lift_x(x, out), -1);
}

static void test_crypto_tr_tagged_hash_single_data(void **state) {
    (void) state;
    /* tagged_hash("TapTweak", G_x) */
    static const uint8_t tag[] = "TapTweak";
    static const uint8_t data[32] = {
        0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62,
        0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce,
        0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
    };
    static const uint8_t expected[32] = {
        0x3c, 0xf5, 0x21, 0x6d, 0x47, 0x6a, 0x5e, 0x63, 0x7b, 0xf0,
        0xda, 0x67, 0x4e, 0x50, 0xdd, 0xf5, 0x5c, 0x40, 0x32, 0x70,
        0xdd, 0x36, 0x49, 0x4d, 0xfc, 0xca, 0x43, 0x81, 0x32, 0xfa,
        0x30, 0xe7,
    };
    uint8_t out[32];
    crypto_tr_tagged_hash(tag, sizeof(tag) - 1, data, sizeof(data), NULL, 0,
                          out);
    assert_memory_equal(out, expected, 32);
}

static void test_crypto_tr_tagged_hash_two_parts(void **state) {
    (void) state;
    /* tagged_hash("TestTag", "hello" || "world") — same expected as the
     * streaming variant above; the two ways of feeding data must agree. */
    static const uint8_t tag[] = "TestTag";
    static const uint8_t expected[32] = {
        0x81, 0x13, 0xad, 0xac, 0x16, 0x04, 0xa6, 0xd0, 0x74, 0x0c,
        0x15, 0x9f, 0xc4, 0xcf, 0x2b, 0xbe, 0x54, 0xc8, 0x10, 0x34,
        0x19, 0x35, 0x10, 0x54, 0xbe, 0x4e, 0x77, 0xe4, 0xaf, 0x80,
        0x20, 0xd9,
    };
    uint8_t out[32];
    crypto_tr_tagged_hash(tag, sizeof(tag) - 1,
                          (const uint8_t *) "hello", 5,
                          (const uint8_t *) "world", 5, out);
    assert_memory_equal(out, expected, 32);
}

static void test_crypto_tr_combine_taptree_hashes_sorted(void **state) {
    (void) state;
    static const uint8_t left[32] = {
        0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
        0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
        0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    };
    static const uint8_t right[32] = {
        0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb,
        0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb,
        0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb,
    };
    static const uint8_t expected[32] = {
        0x9e, 0xbc, 0xd2, 0x4c, 0xc8, 0xce, 0x07, 0x23, 0x30, 0x06,
        0x0f, 0xa7, 0x64, 0xfc, 0x18, 0xf5, 0x17, 0xb3, 0x85, 0x6b,
        0x26, 0x41, 0x15, 0x73, 0x9c, 0xb2, 0xbb, 0xf3, 0xa0, 0x55,
        0x14, 0x2b,
    };
    uint8_t out[32];
    crypto_tr_combine_taptree_hashes(left, right, out);
    assert_memory_equal(out, expected, 32);
}

static void test_crypto_tr_combine_taptree_hashes_reversed(void **state) {
    (void) state;
    /* The function must sort by lexicographic order, so swapping left
     * and right should yield the same combined hash. */
    static const uint8_t a[32] = {
        0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
        0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
        0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    };
    static const uint8_t b[32] = {
        0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb,
        0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb,
        0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb,
    };
    uint8_t out_ab[32], out_ba[32];
    crypto_tr_combine_taptree_hashes(a, b, out_ab);
    crypto_tr_combine_taptree_hashes(b, a, out_ba);
    assert_memory_equal(out_ab, out_ba, 32);
}

static void test_crypto_tr_tweak_pubkey_empty_h(void **state) {
    (void) state;
    /* taproot_tweak_pubkey(G_x, "") */
    static const uint8_t pubkey[32] = {
        0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62,
        0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce,
        0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
    };
    static const uint8_t expected[32] = {
        0xda, 0x47, 0x10, 0x96, 0x4f, 0x78, 0x52, 0x69, 0x5d, 0xe2,
        0xda, 0x02, 0x52, 0x90, 0xe2, 0x4a, 0xf6, 0xd8, 0xc2, 0x81,
        0xde, 0x5a, 0x0b, 0x90, 0x2b, 0x71, 0x35, 0xfd, 0x9f, 0xd7,
        0x4d, 0x21,
    };
    uint8_t out[32];
    uint8_t y_parity = 0;
    assert_int_equal(crypto_tr_tweak_pubkey(pubkey, NULL, 0, &y_parity, out), 0);
    assert_int_equal(y_parity, 1);
    assert_memory_equal(out, expected, 32);
}

static void test_crypto_tr_tweak_pubkey_with_h(void **state) {
    (void) state;
    /* taproot_tweak_pubkey(G_x, h) for a non-empty 32-byte h */
    static const uint8_t pubkey[32] = {
        0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62,
        0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce,
        0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
    };
    static const uint8_t h[32] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23,
        0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
        0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
        0xcd, 0xef,
    };
    static const uint8_t expected[32] = {
        0x5a, 0x10, 0x17, 0x2d, 0x23, 0x92, 0xd8, 0xe0, 0x2f, 0x3f,
        0x67, 0x1e, 0x13, 0x51, 0x13, 0x34, 0x0d, 0x17, 0xff, 0x17,
        0x4f, 0x65, 0x0b, 0x57, 0xd7, 0x68, 0xc1, 0xc6, 0x5e, 0x4d,
        0xe9, 0xe4,
    };
    uint8_t out[32];
    uint8_t y_parity = 0;
    assert_int_equal(crypto_tr_tweak_pubkey(pubkey, h, sizeof(h), &y_parity, out),
                     0);
    assert_int_equal(y_parity, 1);
    assert_memory_equal(out, expected, 32);
}

static void test_crypto_tr_tweak_seckey_empty_h(void **state) {
    (void) state;
    /* taproot_tweak_seckey(seckey=1, ""). Since pubkey(1) = G has even y,
     * the tweaked seckey is t = tagged_hash("TapTweak", G_x). */
    static const uint8_t seckey_1[32] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    };
    static const uint8_t expected[32] = {
        0x3c, 0xf5, 0x21, 0x6d, 0x47, 0x6a, 0x5e, 0x63, 0x7b, 0xf0,
        0xda, 0x67, 0x4e, 0x50, 0xdd, 0xf5, 0x5c, 0x40, 0x32, 0x70,
        0xdd, 0x36, 0x49, 0x4d, 0xfc, 0xca, 0x43, 0x81, 0x32, 0xfa,
        0x30, 0xe8,
    };
    uint8_t out[32];
    assert_int_equal(crypto_tr_tweak_seckey(seckey_1, NULL, 0, out), 0);
    assert_memory_equal(out, expected, 32);
}

static void test_crypto_tr_tweak_seckey_with_h(void **state) {
    (void) state;
    /* taproot_tweak_seckey(seckey=3, h) */
    static const uint8_t seckey_3[32] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3,
    };
    static const uint8_t h[32] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23,
        0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
        0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
        0xcd, 0xef,
    };
    static const uint8_t expected[32] = {
        0x34, 0xbb, 0x44, 0x56, 0xbb, 0x5d, 0xc8, 0xd1, 0x7e, 0x49,
        0xca, 0xf2, 0x97, 0x20, 0x04, 0x09, 0x91, 0x5c, 0x33, 0xf7,
        0x04, 0x04, 0x0a, 0x4c, 0x43, 0x9d, 0x41, 0xe3, 0x10, 0xe2,
        0x1b, 0xc0,
    };
    uint8_t out[32];
    assert_int_equal(crypto_tr_tweak_seckey(seckey_3, h, sizeof(h), out), 0);
    assert_memory_equal(out, expected, 32);
}

/* ---------------------------------------------------------------- */
/* crypto_sp_tweak_pubkey / crypto_sp_tweak_seckey                   */
/* ---------------------------------------------------------------- */

/*
 * Receiving test vectors of BIP-0352, from bip-0352/send_and_receive_test_vectors.json in the
 * bitcoin/bips repository, at commit 01b72c1d9261c9c8fef2708387824180c217ee4f. For an expected
 * output of a recipient: the spend_priv_key of the recipient, the priv_key_tweak of the output
 * (which includes the tweak of the label, if any), and its x-only pub_key.
 * The parities are the ones of the y coordinates of the spend public key and of the output key:
 * the four vectors cover all the combinations.
 */
static const struct {
    uint8_t spend_seckey[32];
    uint8_t tweak[32];
    uint8_t output_key[32];
    uint8_t spend_pubkey_parity;
    uint8_t output_key_parity;
} bip352_vectors[] = {
    // "Simple send: two inputs", [0].receiving[0].expected.outputs[0]
    {.spend_seckey = {0x9d, 0x6a, 0xd8, 0x55, 0xce, 0x34, 0x17, 0xef, 0x84, 0xe8, 0x36,
                      0x89, 0x2e, 0x5a, 0x56, 0x39, 0x2b, 0xfb, 0xa0, 0x5f, 0xa5, 0xd9,
                      0x7c, 0xce, 0xa3, 0x0e, 0x26, 0x6f, 0x54, 0x0e, 0x08, 0xb3},
     .tweak = {0xf4, 0x38, 0xb4, 0x01, 0x79, 0xa3, 0xc4, 0x26, 0x2d, 0xe1, 0x29,
               0x86, 0xc0, 0xe6, 0xcc, 0xe0, 0x63, 0x40, 0x07, 0xcd, 0xc7, 0x9c,
               0x1d, 0xcd, 0x3e, 0x20, 0xb9, 0xeb, 0xc2, 0xe7, 0xee, 0xf6},
     .output_key = {0x3e, 0x9f, 0xce, 0x73, 0xd4, 0xe7, 0x7a, 0x48, 0x09, 0x90, 0x8e,
                    0x3c, 0x3a, 0x2e, 0x54, 0xee, 0x14, 0x7b, 0x93, 0x12, 0xdc, 0x50,
                    0x44, 0xa1, 0x93, 0xd1, 0xfc, 0x85, 0xde, 0x46, 0xe3, 0xc1},
     .spend_pubkey_parity = 0,
     .output_key_parity = 1},
    // "Multiple outputs: multiple outputs, multiple recipients",
    // [11].receiving[0].expected.outputs[1]
    {.spend_seckey = {0x99, 0x02, 0xc3, 0xc5, 0x6e, 0x84, 0x00, 0x2a, 0x7c, 0xd4, 0x10,
                      0x11, 0x3a, 0x9a, 0xb2, 0x1d, 0x14, 0x2b, 0xe7, 0xf5, 0x3c, 0xf5,
                      0x20, 0x07, 0x20, 0xbb, 0x01, 0x31, 0x4c, 0x5e, 0xb9, 0x20},
     .tweak = {0x2f, 0x17, 0xea, 0x87, 0x3a, 0x00, 0x47, 0xfc, 0x01, 0xba, 0x80,
               0x10, 0xfe, 0xf0, 0x96, 0x9e, 0x76, 0xd0, 0xe4, 0x28, 0x3f, 0x60,
               0x0d, 0x48, 0xf7, 0x35, 0x09, 0x8b, 0x1f, 0xee, 0x6e, 0xb9},
     .output_key = {0x84, 0x17, 0x92, 0xc3, 0x3c, 0x9d, 0xc6, 0x19, 0x3e, 0x76, 0x74,
                    0x41, 0x34, 0x12, 0x5d, 0x40, 0xad, 0xd8, 0xf2, 0xf4, 0xa9, 0x64,
                    0x75, 0xf2, 0x8b, 0xa1, 0x50, 0xbe, 0x03, 0x2d, 0x64, 0xe8},
     .spend_pubkey_parity = 1,
     .output_key_parity = 1},
    // "Receiving with labels: label with even parity", [12].receiving[0].expected.outputs[0]
    {.spend_seckey = {0x9d, 0x6a, 0xd8, 0x55, 0xce, 0x34, 0x17, 0xef, 0x84, 0xe8, 0x36,
                      0x89, 0x2e, 0x5a, 0x56, 0x39, 0x2b, 0xfb, 0xa0, 0x5f, 0xa5, 0xd9,
                      0x7c, 0xce, 0xa3, 0x0e, 0x26, 0x6f, 0x54, 0x0e, 0x08, 0xb3},
     .tweak = {0x51, 0xd4, 0xe9, 0xd0, 0xd4, 0x82, 0xb5, 0x70, 0x01, 0x09, 0xb4,
               0xb2, 0xe1, 0x6f, 0xf5, 0x08, 0x26, 0x9b, 0x03, 0xd8, 0x00, 0x19,
               0x2a, 0x04, 0x3d, 0x61, 0xdc, 0xa4, 0xa0, 0xa7, 0x2a, 0x52},
     .output_key = {0xd0, 0x14, 0xd4, 0x86, 0x0f, 0x67, 0xd6, 0x07, 0xd6, 0x0b, 0x1a,
                    0xf7, 0x0e, 0x0e, 0xe2, 0x36, 0xb9, 0x96, 0x58, 0xb6, 0x1b, 0xb7,
                    0x69, 0x83, 0x2a, 0xcb, 0xbe, 0x87, 0xc3, 0x74, 0x43, 0x9a},
     .spend_pubkey_parity = 0,
     .output_key_parity = 0},
    // "Single recipient: use silent payments for sender change",
    // [18].receiving[0].expected.outputs[0]
    {.spend_seckey = {0xb8, 0xf8, 0x73, 0x88, 0xcb, 0xb4, 0x19, 0x34, 0xc5, 0x0d, 0xac,
                      0xa0, 0x18, 0x90, 0x1b, 0x00, 0x07, 0x0a, 0x5f, 0xf6, 0xcc, 0x25,
                      0xa7, 0xe9, 0xe7, 0x16, 0xa9, 0xd5, 0xb9, 0xe4, 0xd6, 0x64},
     .tweak = {0x80, 0xcd, 0x76, 0x7e, 0xd2, 0x0b, 0xd0, 0xbb, 0x7d, 0x8e, 0xa5,
               0xe8, 0x03, 0xf8, 0xc3, 0x81, 0x29, 0x3a, 0x62, 0xe8, 0xa0, 0x73,
               0xcf, 0x46, 0xfb, 0x00, 0x81, 0xda, 0x46, 0xe6, 0x4e, 0x1f},
     .output_key = {0xbe, 0x36, 0x8e, 0x28, 0x97, 0x9d, 0x95, 0x02, 0x45, 0xd7, 0x42,
                    0x89, 0x1a, 0xe6, 0x06, 0x40, 0x20, 0xba, 0x54, 0x8c, 0x1e, 0x2e,
                    0x65, 0xa6, 0x39, 0xa8, 0xbb, 0x06, 0x75, 0xd9, 0x5c, 0xff},
     .spend_pubkey_parity = 1,
     .output_key_parity = 0},
};

/* The compressed public key of a secret key */
static void get_compressed_pubkey(const uint8_t seckey[static 32], uint8_t out[static 33]) {
    cx_ecfp_private_key_t private_key = {.curve = CX_CURVE_256K1, .d_len = 32};
    cx_ecfp_public_key_t public_key;
    memcpy(private_key.d, seckey, 32);
    assert_int_equal(cx_ecfp_generate_pair_no_throw(CX_CURVE_256K1, &public_key, &private_key, 1),
                     CX_OK);
    assert_int_equal(crypto_get_compressed_pubkey(public_key.W, out), 0);
}

static void test_crypto_sp_tweak_bip352_vectors(void **state) {
    (void) state;
    for (size_t i = 0; i < sizeof(bip352_vectors) / sizeof(bip352_vectors[0]); i++) {
        uint8_t spend_pubkey[33];
        get_compressed_pubkey(bip352_vectors[i].spend_seckey, spend_pubkey);
        assert_int_equal(spend_pubkey[0], 2 + bip352_vectors[i].spend_pubkey_parity);

        /* B_spend + tweak * G is the key of the output */
        uint8_t output_key[32];
        assert_int_equal(
            crypto_sp_tweak_pubkey(spend_pubkey, bip352_vectors[i].tweak, output_key),
            0);
        assert_memory_equal(output_key, bip352_vectors[i].output_key, 32);

        /* b_spend + tweak is its secret key, whatever the parity of its public key */
        uint8_t output_seckey[32];
        assert_int_equal(crypto_sp_tweak_seckey(bip352_vectors[i].spend_seckey,
                                                bip352_vectors[i].tweak,
                                                output_seckey),
                         0);
        uint8_t output_pubkey[33];
        get_compressed_pubkey(output_seckey, output_pubkey);
        assert_memory_equal(output_pubkey + 1, bip352_vectors[i].output_key, 32);
        assert_int_equal(output_pubkey[0], 2 + bip352_vectors[i].output_key_parity);
    }
}

/* The spend key is not an x-only key: the opposite public key leads to another output */
static void test_crypto_sp_tweak_pubkey_depends_on_parity(void **state) {
    (void) state;
    uint8_t spend_pubkey[33];
    get_compressed_pubkey(bip352_vectors[0].spend_seckey, spend_pubkey);
    spend_pubkey[0] ^= 1;

    uint8_t output_key[32];
    assert_int_equal(crypto_sp_tweak_pubkey(spend_pubkey, bip352_vectors[0].tweak, output_key), 0);
    assert_memory_not_equal(output_key, bip352_vectors[0].output_key, 32);
}

static void test_crypto_sp_tweak_seckey_in_place(void **state) {
    (void) state;
    uint8_t seckey[32];
    memcpy(seckey, bip352_vectors[0].spend_seckey, 32);
    assert_int_equal(crypto_sp_tweak_seckey(seckey, bip352_vectors[0].tweak, seckey), 0);

    uint8_t expected[32];
    assert_int_equal(crypto_sp_tweak_seckey(bip352_vectors[0].spend_seckey,
                                            bip352_vectors[0].tweak,
                                            expected),
                     0);
    assert_memory_equal(seckey, expected, 32);
    assert_memory_not_equal(seckey, bip352_vectors[0].spend_seckey, 32);
}

/* The tweak must be a scalar t with 0 < t < n: it is never reduced modulo n */
static void test_crypto_sp_tweak_invalid_tweak(void **state) {
    (void) state;
    static const uint8_t zero[32] = {0};
    uint8_t order_plus_one[32];
    memcpy(order_plus_one, secp256k1_n, 32);
    order_plus_one[31] += 1;
    uint8_t all_ones[32];
    memset(all_ones, 0xFF, sizeof(all_ones));
    const uint8_t *invalid_tweaks[] = {zero, secp256k1_n, order_plus_one, all_ones};

    uint8_t spend_pubkey[33];
    get_compressed_pubkey(bip352_vectors[0].spend_seckey, spend_pubkey);

    for (size_t i = 0; i < sizeof(invalid_tweaks) / sizeof(invalid_tweaks[0]); i++) {
        uint8_t out[32];
        assert_int_equal(crypto_sp_tweak_pubkey(spend_pubkey, invalid_tweaks[i], out), -1);

        memset(out, 0xEE, sizeof(out));
        assert_int_equal(
            crypto_sp_tweak_seckey(bip352_vectors[0].spend_seckey, invalid_tweaks[i], out),
            -1);
        for (size_t j = 0; j < sizeof(out); j++) {
            assert_int_equal(out[j], 0);
        }
    }
}

/* The largest valid tweak is n - 1 */
static void test_crypto_sp_tweak_largest_tweak(void **state) {
    (void) state;
    uint8_t tweak[32];  /* n - 1 */
    memcpy(tweak, secp256k1_n, 32);
    tweak[31] -= 1;

    /* 2 + (n - 1) = 1 (mod n), and 2G - G = G */
    static const uint8_t two[32] = {[31] = 2};
    static const uint8_t one[32] = {[31] = 1};
    uint8_t out[32];
    assert_int_equal(crypto_sp_tweak_seckey(two, tweak, out), 0);
    assert_memory_equal(out, one, 32);

    uint8_t spend_pubkey[33];
    get_compressed_pubkey(two, spend_pubkey);
    assert_int_equal(crypto_sp_tweak_pubkey(spend_pubkey, tweak, out), 0);
    assert_memory_equal(out, secp256k1_generator + 1, 32);
}

/* The key of an output is never 0, nor the point at infinity */
static void test_crypto_sp_tweak_null_key(void **state) {
    (void) state;
    uint8_t tweak[32];  /* n - 1, that is, -1 */
    memcpy(tweak, secp256k1_n, 32);
    tweak[31] -= 1;

    /* 1 + (n - 1) = 0 (mod n) */
    static const uint8_t one[32] = {[31] = 1};
    uint8_t out[32];
    memset(out, 0xEE, sizeof(out));
    assert_int_equal(crypto_sp_tweak_seckey(one, tweak, out), -1);
    for (size_t i = 0; i < sizeof(out); i++) {
        assert_int_equal(out[i], 0);
    }

    /* G - G is the point at infinity */
    uint8_t spend_pubkey[33];
    get_compressed_pubkey(one, spend_pubkey);
    assert_int_equal(crypto_sp_tweak_pubkey(spend_pubkey, tweak, out), -1);
}

/* The spend key must be a valid compressed public key */
static void test_crypto_sp_tweak_pubkey_invalid_spend_key(void **state) {
    (void) state;
    static const uint8_t one[32] = {[31] = 1};
    uint8_t spend_pubkey[33];
    uint8_t out[32];

    get_compressed_pubkey(one, spend_pubkey);
    spend_pubkey[0] = 0x04; /* not a compressed key */
    assert_int_equal(crypto_sp_tweak_pubkey(spend_pubkey, one, out), -1);

    memset(spend_pubkey, 0, sizeof(spend_pubkey));
    spend_pubkey[0] = 0x02;
    spend_pubkey[32] = 5; /* no point of the curve has x = 5 */
    assert_int_equal(crypto_sp_tweak_pubkey(spend_pubkey, one, out), -1);
}

int main(void) {
    speculos_bridge_init();
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_bip32_CKDpub_tv2_m_to_m0),
        cmocka_unit_test(test_bip32_CKDpub_in_place),
        cmocka_unit_test(test_bip32_CKDpub_rejects_hardened),
        cmocka_unit_test(test_bip32_CKDpub_rejects_max_depth),
        cmocka_unit_test(test_crypto_ripemd160_empty),
        cmocka_unit_test(test_crypto_ripemd160_abc),
        cmocka_unit_test(test_crypto_ripemd160_1000_a),
        cmocka_unit_test(test_crypto_hash160_empty),
        cmocka_unit_test(test_crypto_hash160_abc),
        cmocka_unit_test(test_crypto_hash160_secp256k1_generator),
        cmocka_unit_test(test_crypto_get_compressed_pubkey_02),
        cmocka_unit_test(test_crypto_get_compressed_pubkey_03),
        cmocka_unit_test(test_crypto_get_compressed_pubkey_in_place),
        cmocka_unit_test(test_crypto_get_compressed_pubkey_invalid),
        cmocka_unit_test(test_crypto_get_uncompressed_pubkey_02),
        cmocka_unit_test(test_crypto_get_uncompressed_pubkey_03),
        cmocka_unit_test(test_crypto_get_uncompressed_pubkey_in_place),
        cmocka_unit_test(test_crypto_get_uncompressed_pubkey_invalid_prefix),
        cmocka_unit_test(test_crypto_get_uncompressed_pubkey_not_on_curve),
        cmocka_unit_test(test_crypto_get_uncompressed_pubkey_x_not_in_field),
        cmocka_unit_test(test_crypto_get_checksum_empty),
        cmocka_unit_test(test_crypto_get_checksum_hello),
        cmocka_unit_test(test_crypto_get_compressed_pubkey_at_path_master),
        cmocka_unit_test(test_crypto_get_compressed_pubkey_at_path_unhardened),
        cmocka_unit_test(test_crypto_get_compressed_pubkey_at_path_bip44_account),
        cmocka_unit_test(test_crypto_get_compressed_pubkey_at_path_bip44_first_address),
        cmocka_unit_test(test_crypto_get_key_fingerprint_bip32_tv2_m0),
        cmocka_unit_test(test_crypto_get_master_key_fingerprint),
        cmocka_unit_test(test_crypto_derive_symmetric_key_slip21),
        cmocka_unit_test(test_crypto_derive_symmetric_key_label_too_long),
        cmocka_unit_test(test_get_extended_pubkey_at_path_master),
        cmocka_unit_test(test_get_extended_pubkey_at_path_unhardened),
        cmocka_unit_test(test_get_extended_pubkey_at_path_bip44_account),
        cmocka_unit_test(test_base58_encode_address_p2pkh_mainnet),
        cmocka_unit_test(test_base58_encode_address_p2pkh_testnet),
        cmocka_unit_test(test_base58_encode_address_two_byte_version),
        cmocka_unit_test(test_base58_encode_address_four_byte_version),
        cmocka_unit_test(test_crypto_ecdsa_sign_sha256_hash_with_key_known_vector),
        cmocka_unit_test(test_crypto_ecdsa_sign_sha256_hash_with_key_no_optional_outputs),
        cmocka_unit_test(test_crypto_tr_tagged_hash_init_custom_tag),
        cmocka_unit_test(test_crypto_tr_tapleaf_hash_init),
        cmocka_unit_test(test_crypto_tr_lift_x_secp256k1_generator),
        cmocka_unit_test(test_crypto_tr_lift_x_not_on_curve),
        cmocka_unit_test(test_crypto_tr_lift_x_not_in_field),
        cmocka_unit_test(test_crypto_tr_tagged_hash_single_data),
        cmocka_unit_test(test_crypto_tr_tagged_hash_two_parts),
        cmocka_unit_test(test_crypto_tr_combine_taptree_hashes_sorted),
        cmocka_unit_test(test_crypto_tr_combine_taptree_hashes_reversed),
        cmocka_unit_test(test_crypto_tr_tweak_pubkey_empty_h),
        cmocka_unit_test(test_crypto_tr_tweak_pubkey_with_h),
        cmocka_unit_test(test_crypto_tr_tweak_seckey_empty_h),
        cmocka_unit_test(test_crypto_tr_tweak_seckey_with_h),
        cmocka_unit_test(test_crypto_sp_tweak_bip352_vectors),
        cmocka_unit_test(test_crypto_sp_tweak_pubkey_depends_on_parity),
        cmocka_unit_test(test_crypto_sp_tweak_seckey_in_place),
        cmocka_unit_test(test_crypto_sp_tweak_invalid_tweak),
        cmocka_unit_test(test_crypto_sp_tweak_largest_tweak),
        cmocka_unit_test(test_crypto_sp_tweak_null_key),
        cmocka_unit_test(test_crypto_sp_tweak_pubkey_invalid_spend_key),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
