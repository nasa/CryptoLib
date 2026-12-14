#include "crypto.h"
#include "utest.h"
#include <fcntl.h>
#include <unistd.h>

#define KEY_PATH    "ut_key_file_key.pem"
#define SECOND_PATH "ut_key_file_second.pem"
#define BEGIN_KEY   "-----BEGIN CRYPTOLIB SYMMETRIC KEY-----\n"
#define END_KEY     "\n-----END CRYPTOLIB SYMMETRIC KEY-----\n"
static const char valid_key[] = BEGIN_KEY "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=" END_KEY;

static int write_file(const char *path, const char *data, size_t size)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    FILE *file = fdopen(fd, "wb");
    if (file == NULL)
    {
        close(fd);
        return -1;
    }
    size_t written = fwrite(data, 1, size, file);
    int    closed  = fclose(file);
    return written == size && closed == 0 ? 0 : -1;
}

static void run_key_file_test(int *utest_result, void (*check)(int *))
{
    KeyInterface interface = get_key_interface_file();
    interface->key_shutdown();
    remove(KEY_PATH);
    remove(SECOND_PATH);
    check(utest_result);
    /* Cleanup still runs when a helper assertion fails. */
    Crypto_Shutdown();
    interface->key_shutdown();
    remove(KEY_PATH);
    remove(SECOND_PATH);
}

static void check_load(int *utest_result)
{
    KeyInterface interface = get_key_interface_file();
    ASSERT_EQ(0, write_file(KEY_PATH, valid_key, sizeof(valid_key) - 1));
    char path[] = KEY_PATH;
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_Key_File(7, path, 32, KEY_ACTIVE));
    path[0] = 'X'; /* Configuration owns a copy of the path. */
    ASSERT_TRUE(interface->get_key(7) == NULL);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, interface->key_init());
    crypto_key_t *key = interface->get_key(7);
    ASSERT_TRUE(key != NULL);
    ASSERT_EQ(32U, key->key_len);
    ASSERT_EQ(KEY_ACTIVE, key->key_state);
    for (uint8_t i = 0; i < 32; ++i)
        ASSERT_EQ(i, key->value[i]);
    ASSERT_TRUE(interface->get_key(6) == NULL);
    ASSERT_TRUE(interface->get_key(NUM_KEYS) == NULL);
    ASSERT_EQ(0, remove(KEY_PATH));
    ASSERT_TRUE(interface->get_key(7) == key); /* Lookups do not reopen files. */
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_FILE_CONFIG, Crypto_Config_Key_File(8, KEY_PATH, 32, KEY_ACTIVE));
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_FILE_CONFIG, Crypto_Clear_Key_File_Config());
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, interface->key_shutdown());
    for (size_t i = 0; i < sizeof(key->value); ++i)
        ASSERT_EQ(0, key->value[i]);
    ASSERT_EQ(0U, key->key_len);
    ASSERT_TRUE(interface->get_key(7) == NULL);
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_FILE_CONFIG, interface->key_init());
}

UTEST(KEY_FILE, LOAD_LOOKUP_AND_SHUTDOWN)
{
    run_key_file_test(utest_result, check_load);
}

static void check_configuration(int *utest_result)
{
    KeyInterface interface = get_key_interface_file();
    char         long_path[KEY_FILE_PATH_MAX + 1];
    memset(long_path, 'x', sizeof(long_path));
    long_path[KEY_FILE_PATH_MAX] = '\0';
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_FILE_CONFIG, interface->key_init());
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_FILE_CONFIG, Crypto_Config_Key_File(NUM_KEYS, KEY_PATH, 32, KEY_ACTIVE));
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_FILE_CONFIG, Crypto_Config_Key_File(0, NULL, 32, KEY_ACTIVE));
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_FILE_CONFIG, Crypto_Config_Key_File(0, "", 32, KEY_ACTIVE));
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_FILE_CONFIG, Crypto_Config_Key_File(0, long_path, 32, KEY_ACTIVE));
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_FILE_CONFIG, Crypto_Config_Key_File(0, KEY_PATH, 0, KEY_ACTIVE));
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_FILE_CONFIG, Crypto_Config_Key_File(0, KEY_PATH, KEY_SIZE + 1, KEY_ACTIVE));
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_FILE_CONFIG, Crypto_Config_Key_File(0, KEY_PATH, 32, KEY_CORRUPTED));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_Key_File(0, KEY_PATH, 32, KEY_PREACTIVE));
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_FILE_CONFIG, Crypto_Config_Key_File(0, SECOND_PATH, 32, KEY_ACTIVE));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Clear_Key_File_Config());
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_Key_File(0, KEY_PATH, 32, KEY_DEACTIVATED));
}

UTEST(KEY_FILE, VALIDATES_CONFIGURATION)
{
    run_key_file_test(utest_result, check_configuration);
}

static void check_partial_failure(int *utest_result)
{
    KeyInterface interface = get_key_interface_file();
    ASSERT_EQ(0, write_file(KEY_PATH, valid_key, sizeof(valid_key) - 1));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_Key_File(0, KEY_PATH, 32, KEY_ACTIVE));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_Key_File(1, SECOND_PATH, 32, KEY_DEACTIVATED));
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_FILE_IO, interface->key_init());
    ASSERT_TRUE(interface->get_key(0) == NULL);
    ASSERT_TRUE(interface->get_key(1) == NULL);
    ASSERT_EQ(0, write_file(SECOND_PATH, valid_key, sizeof(valid_key) - 1));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, interface->key_init());
    ASSERT_TRUE(interface->get_key(0) != NULL);
    ASSERT_EQ(KEY_DEACTIVATED, interface->get_key(1)->key_state);
}

UTEST(KEY_FILE, PARTIAL_LOAD_FAILURE_AND_RETRY)
{
    run_key_file_test(utest_result, check_partial_failure);
}

static void check_bad_files(int *utest_result)
{
    static const char *bad[]     = {"",
                                    "-----BEGIN PRIVATE KEY-----\nAQ==\n-----END PRIVATE KEY-----\n",
                                    BEGIN_KEY "" END_KEY,
                                    BEGIN_KEY "AQ==",
                                    BEGIN_KEY "AQ?=" END_KEY,
                                    BEGIN_KEY "=Q==" END_KEY,
                                    BEGIN_KEY "AQ=A" END_KEY,
                                    BEGIN_KEY "AQ=" END_KEY,
                                    BEGIN_KEY "AB==" END_KEY,
                                    BEGIN_KEY "AQJ=" END_KEY,
                                    BEGIN_KEY "AQ==AQ==" END_KEY,
                                    BEGIN_KEY "AQ==" END_KEY "junk",
                                    BEGIN_KEY "AQ==" END_KEY BEGIN_KEY "AQ==" END_KEY,
                                    BEGIN_KEY "AQID" END_KEY};
    KeyInterface       interface = get_key_interface_file();
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i)
    {
        ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Clear_Key_File_Config());
        ASSERT_EQ(0, write_file(KEY_PATH, bad[i], strlen(bad[i])));
        ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_Key_File(0, KEY_PATH, 1, KEY_ACTIVE));
        ASSERT_EQ(CRYPTO_LIB_ERR_KEY_FILE_FORMAT, interface->key_init());
        ASSERT_TRUE(interface->get_key(0) == NULL);
    }
    ASSERT_EQ(0, write_file(KEY_PATH, valid_key, sizeof(valid_key) - 1));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Clear_Key_File_Config());
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_Key_File(0, KEY_PATH, 31, KEY_ACTIVE));
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_FILE_FORMAT, interface->key_init());
    static char oversized[KEY_FILE_MAX_BYTES + 1];
    memset(oversized, ' ', sizeof(oversized));
    memcpy(oversized, valid_key, sizeof(valid_key) - 1);
    ASSERT_EQ(0, write_file(KEY_PATH, oversized, sizeof(oversized)));
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_FILE_FORMAT, interface->key_init());
}

UTEST(KEY_FILE, REJECTS_MALFORMED_AND_OVERSIZED_FILES)
{
    run_key_file_test(utest_result, check_bad_files);
}

static void check_lengths(int *utest_result)
{
    static const char *encoded[] = {"AQ==", "AQI=", "AQID"};
    KeyInterface       interface = get_key_interface_file();
    char               content[128];
    for (uint32_t len = 1; len <= 3; ++len)
    {
        int size = snprintf(content, sizeof(content), BEGIN_KEY "%s" END_KEY, encoded[len - 1]);
        ASSERT_TRUE(size > 0 && (size_t)size < sizeof(content));
        ASSERT_EQ(0, write_file(KEY_PATH, content, (size_t)size));
        ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_Key_File(0, KEY_PATH, len, KEY_ACTIVE));
        ASSERT_EQ(CRYPTO_LIB_SUCCESS, interface->key_init());
        crypto_key_t *key = interface->get_key(0);
        ASSERT_TRUE(key != NULL);
        for (uint8_t i = 0; i < len; ++i)
            ASSERT_EQ(i + 1, key->value[i]);
        ASSERT_EQ(CRYPTO_LIB_SUCCESS, interface->key_shutdown());
    }
    static char boundary[KEY_FILE_MAX_BYTES];
    size_t      pos = sizeof(BEGIN_KEY) - 1;
    memcpy(boundary, BEGIN_KEY, pos);
    size_t encoded_len = ((KEY_SIZE + 2U) / 3U) * 4U;
    memset(boundary + pos, 'A', encoded_len);
    size_t padding = (3U - KEY_SIZE % 3U) % 3U;
    memset(boundary + pos + encoded_len - padding, '=', padding);
    pos += encoded_len;
    memcpy(boundary + pos, END_KEY, sizeof(END_KEY) - 1);
    pos += sizeof(END_KEY) - 1;
    ASSERT_EQ(0, write_file(KEY_PATH, boundary, pos));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_Key_File(0, KEY_PATH, KEY_SIZE, KEY_PREACTIVE));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, interface->key_init());
    crypto_key_t *key = interface->get_key(0);
    ASSERT_TRUE(key != NULL);
    ASSERT_EQ((uint32_t)KEY_SIZE, key->key_len);
    ASSERT_EQ(KEY_PREACTIVE, key->key_state);
    for (size_t i = 0; i < KEY_SIZE; ++i)
        ASSERT_EQ(0, key->value[i]);
}

UTEST(KEY_FILE, BASE64_PADDING_AND_MAXIMUM_KEY_SIZE)
{
    run_key_file_test(utest_result, check_lengths);
}

#ifdef CRYPTO_TEST_KEY_FILE_FRAMES
static void check_frame(int *utest_result)
{
    ASSERT_EQ(0, write_file(KEY_PATH, valid_key, sizeof(valid_key) - 1));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_Key_File(7, KEY_PATH, 32, KEY_ACTIVE));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_CryptoLib(KEY_TYPE_FILE, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY,
                                                          CRYPTOGRAPHY_TYPE_LIBGCRYPT, IV_INTERNAL));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_TM(CRYPTO_TM_CREATE_FECF_TRUE, TM_IGNORE_ANTI_REPLAY_TRUE,
                                                   TM_CHECK_FECF_FALSE, 0x3F, SA_INCREMENT_NONTRANSMITTED_IV_TRUE));
    TMGvcidManagedParameters_t mp = {0, 3, 0, TM_NO_FECF, 64, TM_NO_OCF, 1};
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_Add_TM_Gvcid_Managed_Parameters(mp));
    remove(CRYPTO_SA_SAVE);
#ifdef SA_FILE
    /* Supply an explicit SA file so this fixture also works without DEBUG fallback. */
    static SecurityAssociation_t saved[NUM_SA];
    memset(saved, 0, sizeof(saved));
    for (uint16_t spi = 0; spi < NUM_SA; ++spi)
        saved[spi].spi = spi;
    ASSERT_EQ(0, write_file(CRYPTO_SA_SAVE, (const char *)saved, sizeof(saved)));
#endif
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Init());
    SecurityAssociation_t *sa = NULL;
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, sa_if->sa_get_from_spi(0, &sa));
    memset(sa, 0, sizeof(*sa));
    sa->sa_state       = SA_OPERATIONAL;
    sa->gvcid_blk.scid = 3;
    sa->est = sa->ast = 1;
    sa->ekid          = 7;
    sa->akid          = 7;
    sa->ecs_len       = 1;
    sa->ecs           = CRYPTO_CIPHER_AES256_GCM;
    sa->iv_len = sa->shivf_len = 12;
    sa->iv[11]                 = 1;
    sa->stmacf_len             = 16;
    sa->abm_len                = sizeof(sa->abm);
    memset(sa->abm, 0xFF, sizeof(sa->abm));
    uint8_t frame[64] = {0, 0x30};
    uint8_t payload[28];
    memset(payload, 0xA5, sizeof(payload));
    memcpy(frame + 20, payload, sizeof(payload));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_TM_ApplySecurity(frame, sizeof(frame)));
    ASSERT_NE(0, memcmp(payload, frame + 20, sizeof(payload)));
    TM_t     processed;
    uint16_t length = 0;
    memset(&processed, 0, sizeof(processed));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_TM_ProcessSecurity(frame, sizeof(frame), &processed, &length));
    ASSERT_EQ((uint16_t)sizeof(payload), processed.tm_pdu_len);
    ASSERT_EQ(0, memcmp(payload, processed.tm_pdu, sizeof(payload)));
    /* A configured but inactive key cannot be used for frame encryption. */
    key_if->get_key(7)->key_state = KEY_DEACTIVATED;
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_STATE_INVALID, Crypto_TM_ApplySecurity(frame, sizeof(frame)));
    key_if->get_key(7)->key_state = KEY_ACTIVE;
    sa->ekid                      = 8;
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_ID_ERROR, Crypto_TM_ApplySecurity(frame, sizeof(frame)));
}

UTEST(KEY_FILE, TM_AES_GCM_ROUND_TRIP)
{
    run_key_file_test(utest_result, check_frame);
}
#endif

UTEST_MAIN();
