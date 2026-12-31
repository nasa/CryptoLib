#include "crypto.h"

#include <limits.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <string.h>

static const char *properties(void)
{
    return EVP_default_properties_is_fips_enabled(NULL) ? "fips=yes" : NULL;
}

static EVP_CIPHER *fetch_cipher(int8_t ecs)
{
    const char *name;
    switch (ecs)
    {
        case CRYPTO_CIPHER_AES256_GCM:
            name = "AES-256-GCM";
            break;
        case CRYPTO_CIPHER_AES256_CBC:
            name = "AES-256-CBC";
            break;
        case CRYPTO_CIPHER_AES256_CCM:
            name = "AES-256-CCM";
            break;
        case CRYPTO_CIPHER_AES256_GCM_SIV:
            name = "AES-256-GCM-SIV";
            break;
        default:
            return NULL;
    }
    return EVP_CIPHER_fetch(NULL, name, properties());
}

static int32_t cryptography_get_ecs_algo(int8_t ecs)
{
    EVP_CIPHER *cipher = fetch_cipher(ecs);
    if (cipher == NULL)
        return CRYPTO_LIB_ERR_UNSUPPORTED_ECS;
    EVP_CIPHER_free(cipher);
    return ecs;
}

static EVP_MAC_CTX *new_mac(int8_t acs)
{
    char *algorithm;
    switch (acs)
    {
        case CRYPTO_MAC_CMAC_AES256:
            algorithm = "AES-256-CBC";
            break;
        case CRYPTO_MAC_HMAC_SHA256:
            algorithm = "SHA256";
            break;
        case CRYPTO_MAC_HMAC_SHA512:
            algorithm = "SHA512";
            break;
        default:
            return NULL;
    }

    int         cmac  = acs == CRYPTO_MAC_CMAC_AES256;
    const char *query = properties();
    EVP_MAC    *mac   = EVP_MAC_fetch(NULL, cmac ? "CMAC" : "HMAC", query);
    if (mac == NULL)
        return NULL;
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
    EVP_MAC_free(mac);
    OSSL_PARAM params[3];
    size_t     count = 0;
    params[count++] =
        OSSL_PARAM_construct_utf8_string(cmac ? OSSL_MAC_PARAM_CIPHER : OSSL_MAC_PARAM_DIGEST, algorithm, 0);
    if (query != NULL)
        params[count++] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_PROPERTIES, (char *)query, 0);
    params[count] = OSSL_PARAM_construct_end();
    if (ctx != NULL && EVP_MAC_CTX_set_params(ctx, params) != 1)
    {
        EVP_MAC_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

static int32_t cryptography_get_acs_algo(int8_t acs)
{
    EVP_MAC_CTX *ctx = new_mac(acs);
    if (ctx == NULL)
        return CRYPTO_LIB_ERR_UNSUPPORTED_ACS;
    EVP_MAC_CTX_free(ctx);
    return acs;
}

static int32_t process_mac(uint8_t *out, size_t capacity, const uint8_t *in, size_t length, const uint8_t *key,
                           uint32_t key_len, uint32_t iv_len, uint8_t *generated, const uint8_t *expected,
                           uint32_t tag_len, const uint8_t *aad, uint32_t aad_len, uint8_t acs)
{
    if (!key || (!generated && !expected) || (aad_len && !aad) || (length && (!in || !out)))
        return CRYPTO_LIB_ERR_NULL_BUFFER;
    if (capacity < length)
        return CRYPTO_LIB_ERR_BUFFER_SIZE;
    if (iv_len)
        return CRYPTO_LIB_ERR_IV_NOT_SUPPORTED_FOR_ACS_ALGO;
    int32_t required = Crypto_Get_ACS_Algo_Keylen(acs);
    if (required < 0)
        return CRYPTO_LIB_ERR_UNSUPPORTED_ACS;
    if (key_len != (uint32_t)required)
        return CRYPTO_LIB_ERR_KEY_LENGTH_ERROR;

    EVP_MAC_CTX *ctx = new_mac(acs);
    if (!ctx)
        return CRYPTO_LIB_ERR_UNSUPPORTED_ACS;
    uint8_t digest[EVP_MAX_MD_SIZE];
    size_t  digest_len = 0;
    int32_t status     = expected ? CRYPTO_LIB_ERR_MAC_VALIDATION_ERROR : CRYPTO_LIB_ERR_MAC_RETRIEVAL_ERROR;
    if (tag_len && EVP_MAC_init(ctx, key, key_len, NULL) == 1 && (!aad_len || EVP_MAC_update(ctx, aad, aad_len) == 1) &&
        EVP_MAC_final(ctx, digest, &digest_len, sizeof(digest)) == 1 && tag_len <= digest_len &&
        (!expected || CRYPTO_memcmp(expected, digest, tag_len) == 0))
    {
        if (length)
            memmove(out, in, length);
        if (generated)
            memcpy(generated, digest, tag_len);
        status = CRYPTO_LIB_SUCCESS;
    }
    OPENSSL_cleanse(digest, sizeof(digest));
    EVP_MAC_CTX_free(ctx);
    return status;
}

static int32_t cryptography_authenticate(uint8_t *out, size_t capacity, uint8_t *in, size_t length, uint8_t *key,
                                         uint32_t key_len, SecurityAssociation_t *sa, uint8_t *iv, uint32_t iv_len,
                                         uint8_t *tag, uint32_t tag_len, uint8_t *aad, uint32_t aad_len, uint8_t ecs,
                                         uint8_t acs, char *cookies)
{
    (void)sa;
    (void)iv;
    (void)ecs;
    (void)cookies;
    return process_mac(out, capacity, in, length, key, key_len, iv_len, tag, NULL, tag_len, aad, aad_len, acs);
}

static int32_t cryptography_validate_authentication(uint8_t *out, size_t capacity, const uint8_t *in, size_t length,
                                                    uint8_t *key, uint32_t key_len, SecurityAssociation_t *sa,
                                                    const uint8_t *iv, uint32_t iv_len, const uint8_t *tag,
                                                    uint32_t tag_len, const uint8_t *aad, uint32_t aad_len, uint8_t ecs,
                                                    uint8_t acs, char *cookies)
{
    (void)sa;
    (void)iv;
    (void)ecs;
    (void)cookies;
    return process_mac(out, capacity, in, length, key, key_len, iv_len, NULL, tag, tag_len, aad, aad_len, acs);
}

static int32_t process_cipher(int encrypt, uint8_t *out, size_t capacity, const uint8_t *in, size_t length,
                              const uint8_t *key, uint32_t key_len, const SecurityAssociation_t *sa, const uint8_t *iv,
                              uint32_t iv_len, uint8_t *tag, uint32_t tag_len, const uint8_t *aad, uint32_t aad_len,
                              int transform, int authenticate, const uint8_t *ecs)
{
    if (!ecs)
        return CRYPTO_LIB_ERR_NULL_ECS_PTR;
    if (!in && !length && !encrypt && transform)
    {
        in     = out;
        length = capacity;
    }
    if (!key || (length && (!in || !out)) || (aad_len && !aad))
        return CRYPTO_LIB_ERR_NULL_BUFFER;
    if (length > capacity || length > INT_MAX - EVP_MAX_BLOCK_LENGTH || aad_len > INT_MAX)
        return CRYPTO_LIB_ERR_BUFFER_SIZE;
    if (key_len != AES256_GCM_KEYLEN)
        return CRYPTO_LIB_ERR_KEY_LENGTH_ERROR;
    if (authenticate && (!tag || !tag_len || tag_len > 16))
        return CRYPTO_LIB_ERR_MAC_VALIDATION_ERROR;

    uint8_t full_iv[MAX_IV_LEN];
    if (iv_len > sizeof(full_iv) || (iv_len && !iv))
        return CRYPTO_LIB_ERR_INVALID_SA_IV_CONFIG;
    if (!encrypt && sa && sa->iv_len != iv_len)
    {
        if (sa->iv_len < iv_len || sa->iv_len > sizeof(full_iv) || sa->iv_len > sizeof(sa->iv))
            return CRYPTO_LIB_ERR_INVALID_SA_IV_CONFIG;
        size_t prefix = sa->iv_len - iv_len;
        memcpy(full_iv, sa->iv, prefix);
        if (iv_len)
            memcpy(full_iv + prefix, iv, iv_len);
        iv     = full_iv;
        iv_len = sa->iv_len;
    }
    if (!iv_len)
        return CRYPTO_LIB_ERR_NULL_IV;

    int cbc = *ecs == CRYPTO_CIPHER_AES256_CBC;
    int ccm = *ecs == CRYPTO_CIPHER_AES256_CCM;
    int siv = *ecs == CRYPTO_CIPHER_AES256_GCM_SIV;
    if ((!transform && !authenticate) || (cbc && (authenticate || aad_len || length % 16)) ||
        (ccm && (!authenticate || tag_len < 4 || tag_len % 2)) || (siv && (!authenticate || tag_len != 16)))
        return CRYPTO_LIB_ERR_UNSUPPORTED_MODE;
    if ((cbc && iv_len != 12 && iv_len != 16) || (ccm && (iv_len < 7 || iv_len > 13)) || (siv && iv_len != 12))
        return CRYPTO_LIB_ERR_INVALID_SA_IV_CONFIG;
    if (cbc && iv_len == 12)
    {
        memmove(full_iv, iv, iv_len);
        memset(full_iv + iv_len, 0, 16 - iv_len);
        iv = full_iv;
    }

    EVP_CIPHER *cipher = fetch_cipher(*ecs);
    if (!cipher)
        return CRYPTO_LIB_ERR_UNSUPPORTED_ECS;
    EVP_CIPHER_CTX *ctx     = EVP_CIPHER_CTX_new();
    size_t          payload = transform ? length : 0;
    uint8_t        *result  = OPENSSL_malloc(payload + EVP_MAX_BLOCK_LENGTH);
    int32_t         status  = encrypt ? CRYPTO_LIB_ERR_ENCRYPTION_ERROR : CRYPTO_LIB_ERR_DECRYPT_ERROR;
    int             written = 0, final_len = 0;
    int             direction = encrypt || (!authenticate && !cbc);
    if (!ctx || !result || EVP_CipherInit_ex2(ctx, cipher, NULL, NULL, direction, NULL) != 1)
        goto cleanup;
    if (cbc)
    {
        if (EVP_CIPHER_CTX_set_padding(ctx, 0) != 1)
            goto cleanup;
    }
    else if (!siv && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, iv_len, NULL) != 1)
        goto cleanup;
    if ((ccm || (!encrypt && authenticate)) &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, tag_len, encrypt ? NULL : tag) != 1)
        goto cleanup;
    if (EVP_CipherInit_ex2(ctx, NULL, key, iv, direction, NULL) != 1)
        goto cleanup;
    if (ccm && EVP_CipherUpdate(ctx, NULL, &written, NULL, (int)payload) != 1)
        goto cleanup;
    if (aad_len && EVP_CipherUpdate(ctx, NULL, &written, aad, (int)aad_len) != 1)
        goto cleanup;
    if (!encrypt && authenticate)
        status = CRYPTO_LIB_ERR_MAC_VALIDATION_ERROR;
    if (EVP_CipherUpdate(ctx, result, &written, payload ? in : result, (int)payload) != 1 ||
        EVP_CipherFinal_ex(ctx, result + written, &final_len) != 1 || (size_t)(written + final_len) != payload)
        goto cleanup;
    if (encrypt && authenticate && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, tag_len, tag) != 1)
    {
        status = CRYPTO_LIB_ERR_MAC_RETRIEVAL_ERROR;
        goto cleanup;
    }
    if (length)
        memmove(out, transform ? result : in, length);
    status = CRYPTO_LIB_SUCCESS;

cleanup:
    OPENSSL_clear_free(result, payload + EVP_MAX_BLOCK_LENGTH);
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return status;
}

static int32_t cryptography_encrypt(uint8_t *out, size_t capacity, uint8_t *in, size_t length, uint8_t *key,
                                    uint32_t key_len, SecurityAssociation_t *sa, uint8_t *iv, uint32_t iv_len,
                                    uint8_t *ecs, uint8_t padding, char *cookies)
{
    (void)padding;
    (void)cookies;
    return process_cipher(1, out, capacity, in, length, key, key_len, sa, iv, iv_len, NULL, 0, NULL, 0, 1, 0, ecs);
}

static int32_t cryptography_decrypt(uint8_t *out, size_t capacity, uint8_t *in, size_t length, uint8_t *key,
                                    uint32_t key_len, SecurityAssociation_t *sa, uint8_t *iv, uint32_t iv_len,
                                    uint8_t *ecs, uint8_t *acs, char *cookies)
{
    (void)acs;
    (void)cookies;
    return process_cipher(0, out, capacity, in, length, key, key_len, sa, iv, iv_len, NULL, 0, NULL, 0, 1, 0, ecs);
}

static int32_t cryptography_aead_encrypt(uint8_t *out, size_t capacity, uint8_t *in, size_t length, uint8_t *key,
                                         uint32_t key_len, SecurityAssociation_t *sa, uint8_t *iv, uint32_t iv_len,
                                         uint8_t *tag, uint32_t tag_len, uint8_t *aad, uint32_t aad_len,
                                         uint8_t transform, uint8_t authenticate, uint8_t use_aad, uint8_t *ecs,
                                         uint8_t *acs, char *cookies)
{
    (void)acs;
    (void)cookies;
    return process_cipher(1, out, capacity, in, length, key, key_len, sa, iv, iv_len, tag, tag_len, aad,
                          use_aad ? aad_len : 0, transform, authenticate, ecs);
}

static int32_t cryptography_aead_decrypt(uint8_t *out, size_t capacity, uint8_t *in, size_t length, uint8_t *key,
                                         uint32_t key_len, SecurityAssociation_t *sa, uint8_t *iv, uint32_t iv_len,
                                         uint8_t *tag, uint32_t tag_len, uint8_t *aad, uint32_t aad_len,
                                         uint8_t transform, uint8_t authenticate, uint8_t use_aad, uint8_t *ecs,
                                         uint8_t *acs, char *cookies)
{
    (void)acs;
    (void)cookies;
    return process_cipher(0, out, capacity, in, length, key, key_len, sa, iv, iv_len, tag, tag_len, aad,
                          use_aad ? aad_len : 0, transform, authenticate, ecs);
}

static int32_t cryptography_init(void)
{
    return OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, NULL) == 1 ? CRYPTO_LIB_SUCCESS : CRYPTO_LIB_ERROR;
}

static int32_t cryptography_config(void)
{
    return CRYPTO_LIB_SUCCESS;
}

static int32_t cryptography_shutdown(void)
{
    return CRYPTO_LIB_SUCCESS;
}

CryptographyInterface get_cryptography_interface_openssl(void)
{
    static CryptographyInterfaceStruct interface = {
        .cryptography_config                  = cryptography_config,
        .cryptography_init                    = cryptography_init,
        .cryptography_shutdown                = cryptography_shutdown,
        .cryptography_encrypt                 = cryptography_encrypt,
        .cryptography_decrypt                 = cryptography_decrypt,
        .cryptography_authenticate            = cryptography_authenticate,
        .cryptography_validate_authentication = cryptography_validate_authentication,
        .cryptography_aead_encrypt            = cryptography_aead_encrypt,
        .cryptography_aead_decrypt            = cryptography_aead_decrypt,
        .cryptography_get_acs_algo            = cryptography_get_acs_algo,
        .cryptography_get_ecs_algo            = cryptography_get_ecs_algo,
    };
    return &interface;
}
