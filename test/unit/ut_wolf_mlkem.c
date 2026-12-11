/* wolfSSL-only ML-KEM-1024 proof of concept; enable TEST_WOLFSSL_MLKEM.
 * The provisioned AES key authenticates the KEM messages in these tests.
 * This is not a production rekey protocol or a new SDLS algorithm identifier.
 */
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

#if !defined(WOLFSSL_WC_ML_KEM_1024) || defined(WOLFSSL_NO_ML_KEM) || defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
    defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || defined(WOLFSSL_MLKEM_NO_DECAPSULATE) || !defined(HAVE_HKDF)
#error "TEST_WOLFSSL_MLKEM requires wolfSSL ML-KEM-1024 key generation, encapsulation, decapsulation, and HKDF"
#endif

#include "crypto.h"
#include "key_interface.h"
#include "sa_interface.h"
#include "utest.h"

/* Large buffers and key objects have static storage; no test malloc/calloc. */
static struct
{
    MlKemKey recipient;
    MlKemKey sender;
    WC_RNG   rng;
    int      recipient_ready;
    int      sender_ready;
    int      rng_ready;
    int      crypto_started;
    uint8_t  public_key[WC_ML_KEM_1024_PUBLIC_KEY_SIZE];
    uint8_t  ciphertext[WC_ML_KEM_1024_CIPHER_TEXT_SIZE];
    uint8_t  sender_secret[WC_ML_KEM_SS_SZ];
    uint8_t  recipient_secret[WC_ML_KEM_SS_SZ];
} poc;

static void mlkem_cleanup(void)
{
    if (poc.crypto_started)
        Crypto_Shutdown();
    if (poc.sender_ready)
        wc_MlKemKey_Free(&poc.sender);
    if (poc.recipient_ready)
        wc_MlKemKey_Free(&poc.recipient);
    if (poc.rng_ready)
        wc_FreeRng(&poc.rng);
    memset(&poc, 0, sizeof(poc));
}

static int mlkem_setup(void)
{
    int status;
    memset(&poc, 0, sizeof(poc));
    status = wc_InitRng(&poc.rng);
    if (status != 0)
        return status;
    poc.rng_ready = 1;
    status        = wc_MlKemKey_Init(&poc.recipient, WC_ML_KEM_1024, NULL, INVALID_DEVID);
    if (status != 0)
        return status;
    poc.recipient_ready = 1;
    status              = wc_MlKemKey_Init(&poc.sender, WC_ML_KEM_1024, NULL, INVALID_DEVID);
    if (status != 0)
        return status;
    poc.sender_ready = 1;
    status           = wc_MlKemKey_MakeKey(&poc.recipient, &poc.rng);
    if (status == 0)
        status = wc_MlKemKey_EncodePublicKey(&poc.recipient, poc.public_key, sizeof(poc.public_key));
    if (status == 0)
        status = wc_MlKemKey_DecodePublicKey(&poc.sender, poc.public_key, sizeof(poc.public_key));
    if (status == 0)
        status = wc_MlKemKey_Encapsulate(&poc.sender, poc.ciphertext, poc.sender_secret, &poc.rng);
    return status;
}

/* Keep cleanup outside helpers containing ASSERTs so failed assertions also release wolfCrypt objects. */
static void mlkem_run(int *utest_result, void (*check)(int *))
{
    int status = mlkem_setup();
    if (status == 0)
        check(utest_result);
    mlkem_cleanup();
    ASSERT_EQ(0, status);
}

static void check_shared_secret(int *utest_result)
{
    word32 size = 0;
    ASSERT_EQ(0, wc_MlKemKey_PublicKeySize(&poc.recipient, &size));
    ASSERT_EQ(1568U, size);
    ASSERT_EQ(0, wc_MlKemKey_CipherTextSize(&poc.sender, &size));
    ASSERT_EQ(1568U, size);
    ASSERT_EQ(0, wc_MlKemKey_SharedSecretSize(&poc.recipient, &size));
    ASSERT_EQ(32U, size);
    ASSERT_EQ(0, wc_MlKemKey_Decapsulate(&poc.recipient, poc.recipient_secret, poc.ciphertext, sizeof(poc.ciphertext)));
    ASSERT_EQ(0, memcmp(poc.sender_secret, poc.recipient_secret, sizeof(poc.sender_secret)));
}

UTEST(WOLF_MLKEM_1024, SHARED_SECRET_ROUND_TRIP)
{
    mlkem_run(utest_result, check_shared_secret);
}

static void check_short_ciphertext(int *utest_result)
{
    ASSERT_EQ(BUFFER_E, wc_MlKemKey_Decapsulate(&poc.recipient, poc.recipient_secret, poc.ciphertext,
                                                sizeof(poc.ciphertext) - 1));
}

UTEST(WOLF_MLKEM_1024, REJECTS_TRUNCATED_CIPHERTEXT)
{
    mlkem_run(utest_result, check_short_ciphertext);
}

static void check_modified_ciphertext(int *utest_result)
{
    uint8_t rejected_secret[WC_ML_KEM_SS_SZ];
    poc.ciphertext[0] ^= 1;
    /* ML-KEM uses implicit rejection: success with a different secret, not an error code. */
    ASSERT_EQ(0, wc_MlKemKey_Decapsulate(&poc.recipient, poc.recipient_secret, poc.ciphertext, sizeof(poc.ciphertext)));
    ASSERT_NE(0, memcmp(poc.sender_secret, poc.recipient_secret, sizeof(poc.sender_secret)));
    memcpy(rejected_secret, poc.recipient_secret, sizeof(rejected_secret));
    ASSERT_EQ(0, wc_MlKemKey_Decapsulate(&poc.recipient, poc.recipient_secret, poc.ciphertext, sizeof(poc.ciphertext)));
    ASSERT_EQ(0, memcmp(rejected_secret, poc.recipient_secret, sizeof(rejected_secret)));
}

UTEST(WOLF_MLKEM_1024, MODIFIED_CIPHERTEXT_PRODUCES_REJECTION_SECRET)
{
    mlkem_run(utest_result, check_modified_ciphertext);
}

/* Primary header + SPI + full IV; a 16-byte GCM tag follows the payload. */
enum
{
    POC_PAYLOAD_OFFSET = 6 + 2 + 12,
    POC_FRAME_OVERHEAD = POC_PAYLOAD_OFFSET + 16
};

static void frame_setup(int *utest_result, int aos)
{
    remove(CRYPTO_SA_SAVE);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY,
                                                          CRYPTOGRAPHY_TYPE_WOLFSSL, IV_INTERNAL));
    if (aos)
    {
        AOSGvcidManagedParameters_t mp = {0,          3, 62, AOS_NO_FECF, AOS_NO_FHEC, AOS_NO_IZ, 0, AOS_MAX_FRAME_SIZE,
                                          AOS_NO_OCF, 1};
        ASSERT_EQ(CRYPTO_LIB_SUCCESS,
                  Crypto_Config_AOS(CRYPTO_AOS_CREATE_FECF_TRUE, AOS_IGNORE_ANTI_REPLAY_TRUE, AOS_CHECK_FECF_FALSE,
                                    0x3F, SA_INCREMENT_NONTRANSMITTED_IV_TRUE));
        ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_Add_AOS_Gvcid_Managed_Parameters(mp));
    }
    else
    {
        TMGvcidManagedParameters_t mp = {0, 3, 0, TM_NO_FECF, TM_MAX_FRAME_SIZE, TM_NO_OCF, 1};
        ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_TM(CRYPTO_TM_CREATE_FECF_TRUE, TM_IGNORE_ANTI_REPLAY_TRUE,
                                                       TM_CHECK_FECF_FALSE, 0x3F, SA_INCREMENT_NONTRANSMITTED_IV_TRUE));
        ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_Add_TM_Gvcid_Managed_Parameters(mp));
    }
    poc.crypto_started = 1;
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Init());
    SecurityAssociation_t *sa = NULL;
    /* Entry zero is selected first and configured fully for this isolated test process. */
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, sa_if->sa_get_from_spi(0, &sa));
    memset(sa, 0, sizeof(*sa));
    sa->sa_state       = SA_OPERATIONAL;
    sa->gvcid_blk.scid = 3;
    sa->gvcid_blk.vcid = aos ? 62 : 0;
    sa->est = sa->ast = 1;
    sa->ecs_len       = 1;
    sa->ecs           = CRYPTO_CIPHER_AES256_GCM;
    sa->iv_len = sa->shivf_len = 12;
    sa->iv[11]                 = 1;
    sa->stmacf_len             = 16;
    sa->abm_len                = sizeof(sa->abm);
    memset(sa->abm, 0xFF, sizeof(sa->abm));
}

static void frame_round_trip(int *utest_result, int aos, const uint8_t *payload, uint16_t payload_len,
                             const uint8_t *sender_key, const uint8_t *recipient_key, uint8_t *recovered)
{
    static uint8_t frame[TM_MAX_FRAME_SIZE];
    static TM_t    tm;
    static AOS_t   aos_frame;
    uint16_t       processed_len = 0;
    uint16_t       frame_len     = payload_len + POC_FRAME_OVERHEAD;
    ASSERT_TRUE(frame_len <= sizeof(frame));
    memset(frame, 0, sizeof(frame));
    memset(&tm, 0, sizeof(tm));
    memset(&aos_frame, 0, sizeof(aos_frame));
    frame[1] = aos ? 0xFE : 0x30;
    memcpy(frame + POC_PAYLOAD_OFFSET, payload, payload_len);
    crypto_key_t *key = key_if->get_key(0);
    ASSERT_TRUE(key != NULL);
    key->key_state = KEY_ACTIVE;
    key->key_len   = 32;
    memcpy(key->value, sender_key, 32);
    if (aos)
    {
        aos_gvcid_managed_parameters_array[0].max_frame_size = frame_len;
        ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_AOS_ApplySecurity_WithCapacity(frame, frame_len, sizeof(frame)));
    }
    else
    {
        tm_gvcid_managed_parameters_array[0].max_frame_size = frame_len;
        ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_TM_ApplySecurity_WithCapacity(frame, frame_len, sizeof(frame)));
    }
    ASSERT_NE(0, memcmp(payload, frame + POC_PAYLOAD_OFFSET, payload_len));
    memcpy(key->value, recipient_key, 32);
    if (aos)
    {
        ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_AOS_ProcessSecurity(frame, frame_len, &aos_frame, &processed_len));
        ASSERT_EQ(payload_len, aos_frame.aos_pdu_len);
        ASSERT_EQ(0, memcmp(payload, aos_frame.aos_pdu, payload_len));
        memcpy(recovered, aos_frame.aos_pdu, payload_len);
        frame[frame_len - 1] ^= 1;
        ASSERT_EQ(CRYPTO_LIB_ERR_MAC_VALIDATION_ERROR,
                  Crypto_AOS_ProcessSecurity(frame, frame_len, &aos_frame, &processed_len));
    }
    else
    {
        ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_TM_ProcessSecurity(frame, frame_len, &tm, &processed_len));
        ASSERT_EQ(payload_len, tm.tm_pdu_len);
        ASSERT_EQ(0, memcmp(payload, tm.tm_pdu, payload_len));
        memcpy(recovered, tm.tm_pdu, payload_len);
        frame[frame_len - 1] ^= 1;
        ASSERT_EQ(CRYPTO_LIB_ERR_MAC_VALIDATION_ERROR,
                  Crypto_TM_ProcessSecurity(frame, frame_len, &tm, &processed_len));
    }
}

static void check_frames(int *utest_result, int aos)
{
    static uint8_t recovered[WC_ML_KEM_1024_CIPHER_TEXT_SIZE];
    /* Test-only, pre-provisioned authentication/encryption key for the KEM transport. */
    static const uint8_t bootstrap_key[32] = {0xA5, 0x5A, 0x12, 0x34};
    static const uint8_t message[]         = "Frame protected with an ML-KEM-1024-derived AES-256-GCM key";
    const char *info = aos ? "CryptoLib ML-KEM-1024 PoC AOS downlink" : "CryptoLib ML-KEM-1024 PoC TM downlink";
    uint8_t     sender_key[32], recipient_key[32];
    ASSERT_TRUE(sizeof(poc.ciphertext) + POC_FRAME_OVERHEAD > TC_MAX_FRAME_SIZE);
    frame_setup(utest_result, aos);
    if (*utest_result != 0)
        return;
    /* Send the recipient's public key, then encapsulate with that transported key. */
    frame_round_trip(utest_result, aos, poc.public_key, sizeof(poc.public_key), bootstrap_key, bootstrap_key,
                     recovered);
    if (*utest_result != 0)
        return;
    ASSERT_EQ(0, wc_MlKemKey_DecodePublicKey(&poc.sender, recovered, sizeof(poc.public_key)));
    ASSERT_EQ(0, wc_MlKemKey_Encapsulate(&poc.sender, poc.ciphertext, poc.sender_secret, &poc.rng));
    frame_round_trip(utest_result, aos, poc.ciphertext, sizeof(poc.ciphertext), bootstrap_key, bootstrap_key,
                     recovered);
    if (*utest_result != 0)
        return;
    ASSERT_EQ(0, wc_MlKemKey_Decapsulate(&poc.recipient, poc.recipient_secret, recovered, sizeof(poc.ciphertext)));
    ASSERT_EQ(0, memcmp(poc.sender_secret, poc.recipient_secret, sizeof(poc.sender_secret)));
    /* Domain-separated test traffic key; production needs a complete authenticated rekey protocol. */
    ASSERT_EQ(0, wc_HKDF(WC_SHA256, poc.sender_secret, sizeof(poc.sender_secret), poc.public_key,
                         sizeof(poc.public_key), (const uint8_t *)info, strlen(info), sender_key, sizeof(sender_key)));
    ASSERT_EQ(0, wc_HKDF(WC_SHA256, poc.recipient_secret, sizeof(poc.recipient_secret), poc.public_key,
                         sizeof(poc.public_key), (const uint8_t *)info, strlen(info), recipient_key,
                         sizeof(recipient_key)));
    ASSERT_EQ(0, memcmp(sender_key, recipient_key, sizeof(sender_key)));
    frame_round_trip(utest_result, aos, message, sizeof(message), sender_key, recipient_key, recovered);
}

static void check_tm(int *utest_result)
{
    check_frames(utest_result, 0);
}

static void check_aos(int *utest_result)
{
    check_frames(utest_result, 1);
}

UTEST(WOLF_MLKEM_1024, TM_KEY_ESTABLISHMENT_AND_DERIVED_KEY)
{
    mlkem_run(utest_result, check_tm);
}

UTEST(WOLF_MLKEM_1024, AOS_KEY_ESTABLISHMENT_AND_DERIVED_KEY)
{
    mlkem_run(utest_result, check_aos);
}

UTEST_MAIN();
