/* Built only for wolfSSL configurations. */
#ifdef CRYPTO_TEST_WOLFSSL
#include "../../src/crypto/wolfssl/cryptography_interface_wolfssl.template.c"
#include "utest.h"

UTEST(WOLF_TAG_BOUNDS, AUTHENTICATION_REJECTS_ZERO_LENGTH_TAG)
{
    uint8_t key[32] = {1}, input[16] = {2}, output[16] = {0}, mac[32] = {0};
    ASSERT_EQ(CRYPTO_LIB_ERR_MAC_VALIDATION_ERROR,
              cryptography_validate_authentication(output, sizeof(output), input, sizeof(input), key, sizeof(key), NULL,
                                                   NULL, 0, mac, 0, input, sizeof(input), CRYPTO_CIPHER_NONE,
                                                   CRYPTO_MAC_HMAC_SHA256, NULL));
}

UTEST(WOLF_TAG_BOUNDS, AUTHENTICATION_ACCEPTS_VALID_TAG)
{
    uint8_t key[32] = {1}, input[16] = {2}, output[16] = {0}, mac[32] = {0};
    ASSERT_EQ(CRYPTO_LIB_SUCCESS,
              cryptography_authenticate(output, sizeof(output), input, sizeof(input), key, sizeof(key), NULL, NULL, 0,
                                        mac, sizeof(mac), input, sizeof(input), CRYPTO_CIPHER_NONE,
                                        CRYPTO_MAC_HMAC_SHA256, NULL));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS,
              cryptography_validate_authentication(output, sizeof(output), input, sizeof(input), key, sizeof(key), NULL,
                                                   NULL, 0, mac, sizeof(mac), input, sizeof(input), CRYPTO_CIPHER_NONE,
                                                   CRYPTO_MAC_HMAC_SHA256, NULL));
}

UTEST(WOLF_TAG_BOUNDS, AEAD_REJECTS_ZERO_LENGTH_TAG)
{
    uint8_t key[32] = {1}, input[16] = {2}, output[16] = {0}, mac[32] = {0};
    uint8_t ecs = CRYPTO_CIPHER_AES256_GCM, acs = CRYPTO_MAC_NONE;
    ASSERT_EQ(CRYPTO_LIB_ERR_MAC_VALIDATION_ERROR,
              cryptography_aead_decrypt(output, sizeof(output), input, sizeof(input), key, sizeof(key), NULL, NULL, 0,
                                        mac, 0, input, sizeof(input), 1, 1, 1, &ecs, &acs, NULL));
}

UTEST_MAIN();
#endif
