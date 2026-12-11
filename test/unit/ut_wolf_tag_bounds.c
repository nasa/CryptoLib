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

UTEST(WOLF_TAG_BOUNDS, AEAD_HONORS_DISABLED_AAD)
{
    uint8_t key[32] = {1}, iv[12] = {2}, input[16] = {3}, ciphertext[16] = {0}, output[16] = {0};
    uint8_t mac[16] = {0}, unused_aad[] = {4};
    uint8_t ecs = CRYPTO_CIPHER_AES256_GCM, acs = CRYPTO_MAC_NONE;
    ASSERT_EQ(CRYPTO_LIB_SUCCESS,
              cryptography_aead_encrypt(ciphertext, sizeof(ciphertext), input, sizeof(input), key, sizeof(key), NULL,
                                        iv, sizeof(iv), mac, sizeof(mac), NULL, 0, 1, 1, 0, &ecs, &acs, NULL));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, cryptography_aead_decrypt(output, sizeof(output), ciphertext, sizeof(ciphertext), key,
                                                            sizeof(key), NULL, iv, sizeof(iv), mac, sizeof(mac),
                                                            unused_aad, sizeof(unused_aad), 1, 1, 0, &ecs, &acs, NULL));
    ASSERT_EQ(0, memcmp(input, output, sizeof(input)));
}

UTEST_MAIN();
#endif
