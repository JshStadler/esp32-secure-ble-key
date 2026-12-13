#pragma once
#include <esp_random.h>
#include <psa/crypto.h>

// Check PSA failures explicitly. A failed MAC must never match an empty digest.
static inline bool gate_mac(const uint8_t *nonce, size_t nonce_len,
                         const char *key, uint8_t *out_hmac) {
    if (psa_crypto_init() != PSA_SUCCESS) return false;
    const size_t key_len = strlen(key);
    const psa_algorithm_t alg = PSA_ALG_HMAC(PSA_ALG_SHA_256);
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key_id = 0;
    size_t hmac_len = 0;

    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attributes, alg);
    psa_set_key_type(&attributes, PSA_KEY_TYPE_HMAC);
    psa_set_key_bits(&attributes, key_len * 8);
    psa_set_key_lifetime(&attributes, PSA_KEY_LIFETIME_VOLATILE);

    psa_status_t status = psa_import_key(&attributes,
                                         (const uint8_t *)key, key_len,
                                         &key_id);
    if (status == PSA_SUCCESS) {
        status = psa_mac_compute(key_id, alg,
                                 nonce, nonce_len,
                                 out_hmac, 32,
                                 &hmac_len);
        psa_destroy_key(key_id);
    }
    psa_reset_key_attributes(&attributes);

    return status == PSA_SUCCESS && hmac_len == 32;
}
