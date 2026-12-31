#include "crypto.h"
#include "utest.h"
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <string.h>

UTEST(OPENSSL, GCM_KNOWN_ANSWER)
{
    CryptographyInterface backend = get_cryptography_interface_openssl();
    uint8_t               key[32] = {0}, iv[12] = {0}, data[16] = {0}, tag[16];
    uint8_t               ecs          = CRYPTO_CIPHER_AES256_GCM;
    const uint8_t         ciphertext[] = {0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e,
                                          0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d, 0x18};
    const uint8_t         expected[]   = {0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0,
                                          0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9, 0x19};
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, backend->cryptography_init());
    ASSERT_EQ(CRYPTO_LIB_SUCCESS,
              backend->cryptography_aead_encrypt(data, sizeof(data), data, sizeof(data), key, sizeof(key), NULL, iv,
                                                 sizeof(iv), tag, sizeof(tag), NULL, 0, 1, 1, 0, &ecs, NULL, NULL));
    ASSERT_EQ(0, memcmp(data, ciphertext, sizeof(data)));
    ASSERT_EQ(0, memcmp(tag, expected, sizeof(tag)));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS,
              backend->cryptography_aead_decrypt(data, sizeof(data), NULL, 0, key, sizeof(key), NULL, iv, sizeof(iv),
                                                 tag, sizeof(tag), NULL, 0, 1, 1, 0, &ecs, NULL, NULL));
    ASSERT_EQ(0, memcmp(data, key, sizeof(data)));
}

UTEST(OPENSSL, GCM_SIV_RFC_8452)
{
    CryptographyInterface backend = get_cryptography_interface_openssl();
    uint8_t               ecs     = CRYPTO_CIPHER_AES256_GCM_SIV;
    EVP_CIPHER           *cipher  = EVP_CIPHER_fetch(NULL, "AES-256-GCM-SIV", NULL);
    if (cipher == NULL)
    {
        ASSERT_EQ(CRYPTO_LIB_ERR_UNSUPPORTED_ECS, backend->cryptography_get_ecs_algo(ecs));
        return;
    }
    EVP_CIPHER_free(cipher);
    uint8_t       key[32] = {1}, iv[12] = {3}, data[8] = {1}, tag[16];
    const uint8_t ciphertext[] = {0xc2, 0xef, 0x32, 0x8e, 0x5c, 0x71, 0xc8, 0x3b};
    const uint8_t expected[]   = {0x84, 0x31, 0x22, 0x13, 0x0f, 0x73, 0x64, 0xb7,
                                  0x61, 0xe0, 0xb9, 0x74, 0x27, 0xe3, 0xdf, 0x28};
    ASSERT_EQ(CRYPTO_LIB_SUCCESS,
              backend->cryptography_aead_encrypt(data, sizeof(data), data, sizeof(data), key, sizeof(key), NULL, iv,
                                                 sizeof(iv), tag, sizeof(tag), NULL, 0, 1, 1, 0, &ecs, NULL, NULL));
    ASSERT_EQ(0, memcmp(data, ciphertext, sizeof(data)));
    ASSERT_EQ(0, memcmp(tag, expected, sizeof(tag)));
}

UTEST(OPENSSL, REJECT_INVALID_LENGTHS)
{
    CryptographyInterface backend = get_cryptography_interface_openssl();
    uint8_t               key[32] = {0}, iv[12] = {0}, data[16] = {0}, tag[16] = {0};
    uint8_t               ecs = CRYPTO_CIPHER_AES256_GCM;
    SecurityAssociation_t sa  = {0};
    sa.iv_len                 = 8;
    ASSERT_EQ(CRYPTO_LIB_ERR_INVALID_SA_IV_CONFIG,
              backend->cryptography_aead_decrypt(data, sizeof(data), data, sizeof(data), key, sizeof(key), &sa, iv,
                                                 sizeof(iv), tag, sizeof(tag), NULL, 0, 1, 1, 0, &ecs, NULL, NULL));
    ASSERT_EQ(CRYPTO_LIB_ERR_BUFFER_SIZE,
              backend->cryptography_encrypt(data, sizeof(data) - 1, data, sizeof(data), key, sizeof(key), NULL, iv,
                                            sizeof(iv), &ecs, 0, NULL));
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_LENGTH_ERROR,
              backend->cryptography_encrypt(data, sizeof(data), data, sizeof(data), key, 16, NULL, iv, sizeof(iv), &ecs,
                                            0, NULL));
    uint32_t lengths[] = {0, 17};
    for (size_t index = 0; index < sizeof(lengths) / sizeof(lengths[0]); ++index)
    {
        ASSERT_EQ(CRYPTO_LIB_ERR_MAC_VALIDATION_ERROR,
                  backend->cryptography_aead_decrypt(data, sizeof(data), data, sizeof(data), key, sizeof(key), NULL, iv,
                                                     sizeof(iv), tag, lengths[index], NULL, 0, 1, 1, 0, &ecs, NULL,
                                                     NULL));
        ASSERT_EQ(CRYPTO_LIB_ERR_MAC_VALIDATION_ERROR,
                  backend->cryptography_validate_authentication(NULL, 0, NULL, 0, key, sizeof(key), NULL, NULL, 0, tag,
                                                                lengths[index], data, sizeof(data), 0,
                                                                CRYPTO_MAC_CMAC_AES256, NULL));
    }
}

UTEST(OPENSSL, AEAD_PARTIAL_IV_AND_BAD_TAG)
{
    CryptographyInterface backend = get_cryptography_interface_openssl();
    uint8_t               modes[] = {CRYPTO_CIPHER_AES256_GCM, CRYPTO_CIPHER_AES256_CCM, CRYPTO_CIPHER_AES256_GCM_SIV};
    SecurityAssociation_t sa      = {0};
    sa.iv_len                     = 12;
    sa.iv[0]                      = 9;
    uint8_t key[32] = {1}, aad[5] = {2}, input[19] = {3}, ciphertext[19], output[19], tag[16];
    for (size_t index = 0; index < sizeof(modes); ++index)
    {
        uint8_t ecs = modes[index];
        if (ecs == CRYPTO_CIPHER_AES256_GCM_SIV && backend->cryptography_get_ecs_algo(ecs) < 0)
            continue;
        uint32_t tag_len = ecs == CRYPTO_CIPHER_AES256_GCM_SIV ? 16 : 12;
        ASSERT_EQ(ecs, backend->cryptography_get_ecs_algo(ecs));
        ASSERT_EQ(CRYPTO_LIB_SUCCESS, backend->cryptography_aead_encrypt(
                                          ciphertext, sizeof(ciphertext), input, sizeof(input), key, sizeof(key), &sa,
                                          sa.iv, sa.iv_len, tag, tag_len, aad, sizeof(aad), 1, 1, 1, &ecs, NULL, NULL));
        ASSERT_EQ(CRYPTO_LIB_SUCCESS, backend->cryptography_aead_decrypt(
                                          output, sizeof(output), ciphertext, sizeof(ciphertext), key, sizeof(key), &sa,
                                          sa.iv + 8, 4, tag, tag_len, aad, sizeof(aad), 1, 1, 1, &ecs, NULL, NULL));
        ASSERT_EQ(0, memcmp(input, output, sizeof(input)));
        tag[0] ^= 1;
        memcpy(output, ciphertext, sizeof(output));
        ASSERT_EQ(CRYPTO_LIB_ERR_MAC_VALIDATION_ERROR,
                  backend->cryptography_aead_decrypt(output, sizeof(output), output, sizeof(output), key, sizeof(key),
                                                     &sa, sa.iv, sa.iv_len, tag, tag_len, aad, sizeof(aad), 1, 1, 1,
                                                     &ecs, NULL, NULL));
        ASSERT_EQ(0, memcmp(output, ciphertext, sizeof(output)));
    }
}

UTEST(OPENSSL, TRUNCATED_MAC)
{
    CryptographyInterface backend = get_cryptography_interface_openssl();
    uint8_t               modes[] = {CRYPTO_MAC_CMAC_AES256, CRYPTO_MAC_HMAC_SHA256, CRYPTO_MAC_HMAC_SHA512};
    uint8_t               key[64] = {1}, data[15] = {2}, tag[12];
    for (size_t index = 0; index < sizeof(modes); ++index)
    {
        uint8_t  acs     = modes[index];
        uint32_t key_len = Crypto_Get_ACS_Algo_Keylen(acs);
        ASSERT_EQ(acs, backend->cryptography_get_acs_algo(acs));
        ASSERT_EQ(CRYPTO_LIB_SUCCESS,
                  backend->cryptography_authenticate(NULL, 0, NULL, 0, key, key_len, NULL, NULL, 0, tag, sizeof(tag),
                                                     data, sizeof(data), 0, acs, NULL));
        ASSERT_EQ(CRYPTO_LIB_SUCCESS,
                  backend->cryptography_validate_authentication(NULL, 0, NULL, 0, key, key_len, NULL, NULL, 0, tag,
                                                                sizeof(tag), data, sizeof(data), 0, acs, NULL));
        tag[0] ^= 1;
        ASSERT_EQ(CRYPTO_LIB_ERR_MAC_VALIDATION_ERROR,
                  backend->cryptography_validate_authentication(NULL, 0, NULL, 0, key, key_len, NULL, NULL, 0, tag,
                                                                sizeof(tag), data, sizeof(data), 0, acs, NULL));
    }
}

UTEST(OPENSSL, FIPS_WITHOUT_APPROVED_PROVIDER)
{
    CryptographyInterface backend = get_cryptography_interface_openssl();
    OSSL_LIB_CTX         *ctx     = OSSL_LIB_CTX_new();
    ASSERT_TRUE(ctx != NULL);
    OSSL_PROVIDER *provider = OSSL_PROVIDER_load(ctx, "default");
    ASSERT_TRUE(provider != NULL);
    OSSL_LIB_CTX *previous = OSSL_LIB_CTX_set0_default(ctx);
    uint8_t       key[32] = {0}, iv[12] = {0}, data[16] = {0}, tag[16];
    uint8_t       ecs = CRYPTO_CIPHER_AES256_GCM;
    EXPECT_EQ(ecs, backend->cryptography_get_ecs_algo(ecs));
    EXPECT_EQ(CRYPTO_MAC_HMAC_SHA256, backend->cryptography_get_acs_algo(CRYPTO_MAC_HMAC_SHA256));
    EXPECT_EQ(1, EVP_default_properties_enable_fips(ctx, 1));
    EXPECT_EQ(CRYPTO_LIB_ERR_UNSUPPORTED_ECS, backend->cryptography_get_ecs_algo(ecs));
    EXPECT_EQ(CRYPTO_LIB_ERR_UNSUPPORTED_ECS, backend->cryptography_get_ecs_algo(CRYPTO_CIPHER_AES256_GCM_SIV));
    EXPECT_EQ(CRYPTO_LIB_ERR_UNSUPPORTED_ACS, backend->cryptography_get_acs_algo(CRYPTO_MAC_CMAC_AES256));
    EXPECT_EQ(CRYPTO_LIB_ERR_UNSUPPORTED_ECS,
              backend->cryptography_aead_encrypt(data, sizeof(data), data, sizeof(data), key, sizeof(key), NULL, iv,
                                                 sizeof(iv), tag, sizeof(tag), NULL, 0, 1, 1, 0, &ecs, NULL, NULL));
    EXPECT_EQ(CRYPTO_LIB_ERR_UNSUPPORTED_ACS,
              backend->cryptography_authenticate(NULL, 0, NULL, 0, key, sizeof(key), NULL, NULL, 0, tag, sizeof(tag),
                                                 data, sizeof(data), 0, CRYPTO_MAC_HMAC_SHA256, NULL));
    EXPECT_EQ(1, EVP_default_properties_is_fips_enabled(NULL));
    OSSL_LIB_CTX_set0_default(previous);
    OSSL_PROVIDER_unload(provider);
    OSSL_LIB_CTX_free(ctx);
}

UTEST_MAIN();
