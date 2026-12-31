/* Copyright (C) 2009 - 2022 National Aeronautics and Space Administration.
   All Foreign Rights are Reserved to the U.S. Government.

   This software is provided "as is" without any warranty of any kind, either expressed, implied, or statutory,
   including, but not limited to, any warranty that the software will conform to specifications, any implied warranties
   of merchantability, fitness for a particular purpose, and freedom from infringement, and any warranty that the
   documentation will conform to the program, or any warranty that the software will be error free.

   In no event shall NASA be liable for any damages, including, but not limited to direct, indirect, special or
   consequential damages, arising out of, resulting from, or in any way connected with the software or its
   documentation, whether or not based upon warranty, contract, tort or otherwise, and whether or not loss was sustained
   from, or arose out of the results of, or use of, the software, documentation or services provided hereunder.

   ITC Team
   NASA IV&V
   jstar-development-team@mail.nasa.gov
*/

/**
 *  Unit Tests that make use of TC_ApplySecurity function on the data.
 **/
#include "ut_tc_apply.h"
#include "crypto.h"
#include "crypto_error.h"
#include "sa_interface.h"
#include "utest.h"
#ifdef CRYPTO_MULTITHREADED
#include <pthread.h>
#endif

/**
 * @brief Unit Test: No Crypto_Init()
 *
 * TC_ApplySecurity should reject functionality if the Crypto_Init() function has not been called.
 **/
UTEST(TC_APPLY_SECURITY, NO_CRYPTO_INIT)
{
    remove("sa_save_file.bin");
    // No Crypto_Init(), but we still Configure It;
    char *raw_tc_sdls_ping_h   = "20030015001980d2c70008197f0b00310000b1fe3128";
    char *raw_tc_sdls_ping_b   = NULL;
    int   raw_tc_sdls_ping_len = 0;

    hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_TRUE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;
    int32_t  return_val    = CRYPTO_LIB_ERROR;

    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    ASSERT_EQ(CRYPTO_LIB_ERR_NO_CONFIG, return_val);

    char *error_enum = Crypto_Get_Error_Code_Enum_String(return_val);
    ASSERT_STREQ("CRYPTO_LIB_ERR_NO_CONFIG", error_enum);
    free(raw_tc_sdls_ping_b);
    Crypto_Shutdown();
}

/**
 * @brief Unit Test: No Set Configuration
 **/
UTEST(TC_APPLY_SECURITY, NO_CONFIG)
{
    remove("sa_save_file.bin");
    // No Crypto_Init(), but we still Configure It;
    char *raw_tc_sdls_ping_h   = "20030015001980d2c70008197f0b00310000b1fe3128";
    char *raw_tc_sdls_ping_b   = NULL;
    int   raw_tc_sdls_ping_len = 0;

    hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;
    int32_t  return_val    = CRYPTO_LIB_ERROR;

    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    ASSERT_EQ(CRYPTO_LIB_ERR_NO_CONFIG, return_val);

    char *error_enum = Crypto_Get_Error_Code_Enum_String(return_val);
    ASSERT_STREQ("CRYPTO_LIB_ERR_NO_CONFIG", error_enum);

    free(raw_tc_sdls_ping_b);
    Crypto_Shutdown();
}

/**
 * @brief Unit Test:  Nominal Case
 * This should read a raw_tc_sdls_ping and continue down the "happy Path", finally returning CRYPTO_LIB_SUCCESS
 **/
UTEST(TC_APPLY_SECURITY, HAPPY_PATH_CLEAR)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Init_TC_Unit_Test();
    char *raw_tc_sdls_ping_h   = "20030015000080d2c70008197f0b00310000b1fe3128";
    char *raw_tc_sdls_ping_b   = NULL;
    int   raw_tc_sdls_ping_len = 0;

    hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;

    int32_t return_val = CRYPTO_LIB_ERROR;

    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    Crypto_Shutdown();
    free(raw_tc_sdls_ping_b);
    free(ptr_enc_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
}

/**
 * @brief Unit Test: Nominal Encryption
 **/
UTEST(TC_APPLY_SECURITY, HAPPY_PATH_ENC)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Init_TC_Unit_Test();
    char       *raw_tc_sdls_ping_h   = "20030015000080d2c70008197f0b00310000b1fe3128";
    char       *raw_tc_sdls_ping_b   = NULL;
    int         raw_tc_sdls_ping_len = 0;
    SaInterface sa_if                = get_sa_interface_inmemory();

    hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;

    int32_t return_val = CRYPTO_LIB_ERROR;

    SecurityAssociation_t *test_association;
    // Expose the SADB Security Association for test edits.
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;
    sa_if->sa_get_from_spi(4, &test_association);
    // Set the Key
    test_association->ekid           = 130;
    test_association->gvcid_blk.vcid = 0;
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->ast            = 0;
    test_association->arsn_len       = 0;

    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    Crypto_Shutdown();
    free(raw_tc_sdls_ping_b);
    free(ptr_enc_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
}

/**
 * @brief Unit Test: Nominal Encryption
 **/
UTEST(TC_APPLY_SECURITY, HAPPY_PATH_ENC_BAD_SPI)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Init_TC_Unit_Test();
    char       *raw_tc_sdls_ping_h   = "20030015000080d2c70008197f0b00310000b1fe3128";
    char       *raw_tc_sdls_ping_b   = NULL;
    int         raw_tc_sdls_ping_len = 0;
    SaInterface sa_if                = get_sa_interface_inmemory();

    hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;

    int32_t return_val = CRYPTO_LIB_ERROR;

    SecurityAssociation_t *test_association;
    // Expose the SADB Security Association for test edits.
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;
    sa_if->sa_get_from_spi(4, &test_association);
    // Set the Key
    test_association->ekid           = 130;
    test_association->gvcid_blk.vcid = 0;
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->ast            = 0;
    test_association->arsn_len       = 0;
    test_association->spi            = 5;

    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    Crypto_Shutdown();
    free(raw_tc_sdls_ping_b);
    free(ptr_enc_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_SPI_INDEX_MISMATCH, return_val);
}

/**
 * @brief Unit Test: Nominal Encryption CBC
 **/
UTEST(TC_APPLY_SECURITY, HAPPY_PATH_ENC_CBC)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Init_TC_Unit_Test();
    char       *raw_tc_sdls_ping_h   = "20030015000080d2c70008197f0b00310000b1fe3128";
    char       *raw_tc_sdls_ping_b   = NULL;
    int         raw_tc_sdls_ping_len = 0;
    SaInterface sa_if                = get_sa_interface_inmemory();

    hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;

    int32_t return_val = CRYPTO_LIB_ERROR;

    SecurityAssociation_t *test_association;
    // Expose the SADB Security Association for test edits.
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;
    sa_if->sa_get_from_spi(2, &test_association);
    printf("SPI: %d\n", test_association->spi);
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->ast            = 0;
    test_association->shsnf_len      = 0;
    test_association->arsn_len       = 0;
    test_association->ekid           = 130;
    test_association->gvcid_blk.vcid = 0;

    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);

    Crypto_Shutdown();
    free(raw_tc_sdls_ping_b);
    free(ptr_enc_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
}
/**
 * @brief Unit Test: Nominal Authorized Encryption
 **/
UTEST(TC_APPLY_SECURITY, HAPPY_PATH_AUTH_ENC)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Init_TC_Unit_Test();
    char       *raw_tc_sdls_ping_h   = "20030015000080d2c70008197f0b00310000b1fe3128";
    char       *raw_tc_sdls_ping_b   = NULL;
    int         raw_tc_sdls_ping_len = 0;
    SaInterface sa_if                = get_sa_interface_inmemory();

    hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;

    int32_t return_val = CRYPTO_LIB_ERROR;

    SecurityAssociation_t *test_association;
    // Expose the SADB Security Association for test edits.
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;
    sa_if->sa_get_from_spi(4, &test_association);
    test_association->gvcid_blk.vcid = 0;
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->arsn_len       = 0;
    // Set the Key
    test_association->ekid = 130;

    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    Crypto_Shutdown();
    free(raw_tc_sdls_ping_b);
    free(ptr_enc_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
}

#ifdef CRYPTO_MULTITHREADED
typedef struct
{
    pthread_mutex_t *start;
    uint8_t         *input;
    uint16_t         input_len;
    uint8_t         *output;
    uint16_t         output_len;
    int32_t          status;
} TcApplyThread;

static void *apply_tc_from_thread(void *arg)
{
    TcApplyThread *call = arg;
    pthread_mutex_lock(call->start);
    pthread_mutex_unlock(call->start);
    call->status = Crypto_TC_ApplySecurity(call->input, call->input_len, &call->output, &call->output_len);
    return NULL;
}

typedef struct
{
    pthread_mutex_t *start;
    uint8_t          input[TC_MAX_FRAME_SIZE];
    int              input_len;
    int32_t          status;
} TcProcessThread;

static void *process_tc_from_thread(void *arg)
{
    TcProcessThread *call   = arg;
    TC_t             output = {0};
    pthread_mutex_lock(call->start);
    pthread_mutex_unlock(call->start);
    call->status = Crypto_TC_ProcessSecurity(call->input, &call->input_len, &output);
    return NULL;
}

UTEST(TC_APPLY_SECURITY, CONCURRENT_FRAME_OPERATIONS_SERIALIZE_COUNTERS)
{
    remove("sa_save_file.bin");
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Init_TC_Unit_Test());
    SecurityAssociation_t *sa = NULL;
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, sa_if->sa_get_from_spi(1, &sa));
    sa->sa_state = SA_NONE;
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, sa_if->sa_get_from_spi(4, &sa));
    sa->sa_state       = SA_OPERATIONAL;
    sa->gvcid_blk.vcid = 0;
    sa->arsn_len       = 0;
    sa->ekid           = 130;
    ASSERT_TRUE(sa->iv_len > 0 && sa->shivf_len > 0);
    memset(sa->iv, 0, sa->iv_len);
    sa->iv[sa->iv_len - 1]             = 1;
    crypto_config_tc.process_sdls_pdus = TC_PROCESS_SDLS_PDUS_FALSE;

    char *input     = NULL;
    int   input_len = 0;
    hex_conversion("20030015000080d2c70008197f0b00310000b1fe3128", &input, &input_len);

    enum
    {
        THREAD_COUNT = 8,
        IV_OFFSET    = TC_FRAME_HEADER_SIZE + TC_SEGMENT_HDR_SIZE + SPI_LEN
    };
    pthread_t       threads[THREAD_COUNT];
    TcApplyThread   calls[THREAD_COUNT] = {0};
    pthread_mutex_t start               = PTHREAD_MUTEX_INITIALIZER;
    ASSERT_EQ(0, pthread_mutex_lock(&start));
    int started = 0;
    for (; started < THREAD_COUNT; started++)
    {
        calls[started].start     = &start;
        calls[started].input     = (uint8_t *)input;
        calls[started].input_len = input_len;
        if (pthread_create(&threads[started], NULL, apply_tc_from_thread, &calls[started]) != 0)
        {
            break;
        }
    }
    pthread_mutex_unlock(&start);
    for (int i = 0; i < started; i++)
    {
        pthread_join(threads[i], NULL);
    }
    ASSERT_EQ(THREAD_COUNT, started);
    int first_frame = -1;
    for (int i = 0; i < started; i++)
    {
        ASSERT_EQ(CRYPTO_LIB_SUCCESS, calls[i].status);
        ASSERT_TRUE(calls[i].output_len >= IV_OFFSET + sa->shivf_len);
        if (calls[i].output[IV_OFFSET + sa->shivf_len - 1] == 1)
        {
            first_frame = i;
        }
        for (int j = 0; j < i; j++)
        {
            ASSERT_NE(0, memcmp(calls[i].output + IV_OFFSET, calls[j].output + IV_OFFSET, sa->shivf_len));
        }
    }
    ASSERT_TRUE(first_frame >= 0);

    // Start the receiver just before the first transmitted IV.
    memset(sa->iv, 0, sa->iv_len);
    TcProcessThread receive_calls[2] = {0};
    ASSERT_EQ(0, pthread_mutex_lock(&start));
    started = 0;
    for (; started < 2; started++)
    {
        receive_calls[started].start     = &start;
        receive_calls[started].input_len = calls[first_frame].output_len;
        memcpy(receive_calls[started].input, calls[first_frame].output, calls[first_frame].output_len);
        if (pthread_create(&threads[started], NULL, process_tc_from_thread, &receive_calls[started]) != 0)
        {
            break;
        }
    }
    pthread_mutex_unlock(&start);
    for (int i = 0; i < started; i++)
    {
        pthread_join(threads[i], NULL);
    }
    pthread_mutex_destroy(&start);
    ASSERT_EQ(2, started);
    int32_t first_status  = receive_calls[0].status;
    int32_t second_status = receive_calls[1].status;
    ASSERT_TRUE((first_status == CRYPTO_LIB_SUCCESS && second_status == CRYPTO_LIB_ERR_IV_OUTSIDE_WINDOW) ||
                (second_status == CRYPTO_LIB_SUCCESS && first_status == CRYPTO_LIB_ERR_IV_OUTSIDE_WINDOW));

    for (int i = 0; i < THREAD_COUNT; i++)
    {
        free(calls[i].output);
    }
    free(input);
    Crypto_Shutdown();
}
#endif

/**
 * @brief Unit Test: Nominal Authentication Only, ecs Also Populated
 **/
UTEST(TC_APPLY_SECURITY, HAPPY_PATH_AUTH_ONLY_ECS_SET)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Init_TC_Unit_Test();
    char       *raw_tc_sdls_ping_h   = "20030015000080d2c70008197f0b00310000b1fe3128";
    char       *raw_tc_sdls_ping_b   = NULL;
    int         raw_tc_sdls_ping_len = 0;
    SaInterface sa_if                = get_sa_interface_inmemory();

    hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;

    int32_t return_val = CRYPTO_LIB_ERROR;

    SecurityAssociation_t *test_association;
    int                    process_len;
    TC_t                   tc_sdls_processed_frame;

    // Expose the SADB Security Association for test edits.
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;
    sa_if->sa_get_from_spi(3, &test_association);
    test_association->sa_state  = SA_OPERATIONAL;
    test_association->abm_len   = ABM_SIZE;
    test_association->shivf_len = 0;
    test_association->iv_len    = 0;
    test_association->acs       = CRYPTO_MAC_HMAC_SHA256;
    test_association->ecs_len   = 1;
    test_association->ecs       = CRYPTO_CIPHER_AES256_GCM;

    // The receiver starts at ARSN 0, so the frame must carry ARSN 1
    test_association->arsn[test_association->arsn_len - 1] = 1;

    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);

    sa_if->sa_get_from_spi(3, &test_association);
    memset(test_association->arsn, 0, test_association->arsn_len);
    process_len = enc_frame_len;
    memset(&tc_sdls_processed_frame, 0, sizeof(uint8_t) * TC_SIZE);
    return_val = Crypto_TC_ProcessSecurity(ptr_enc_frame, &process_len, &tc_sdls_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);

    Crypto_Shutdown();
    free(raw_tc_sdls_ping_b);
    free(ptr_enc_frame);
}

/**
 * @brief Unit Test: Nominal Authentication Only With AES-GCM (GMAC), No acs Set
 **/
UTEST(TC_APPLY_SECURITY, HAPPY_PATH_AUTH_ONLY_GMAC)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Init_TC_Unit_Test();
    char       *raw_tc_sdls_ping_h   = "20030015000080d2c70008197f0b00310000b1fe3128";
    char       *raw_tc_sdls_ping_b   = NULL;
    int         raw_tc_sdls_ping_len = 0;
    SaInterface sa_if                = get_sa_interface_inmemory();

    hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;

    int32_t return_val = CRYPTO_LIB_ERROR;

    SecurityAssociation_t *test_association;
    int                    process_len;
    TC_t                   tc_sdls_processed_frame;

    // Expose the SADB Security Association for test edits.
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;
    sa_if->sa_get_from_spi(4, &test_association);
    test_association->gvcid_blk.vcid = 0;
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->arsn_len       = 0;
    test_association->est            = 0;
    test_association->acs            = CRYPTO_MAC_NONE;
    test_association->ekid           = 130;
    test_association->akid           = 131;

    // The receiver starts at IV 0, so the frame must carry IV 1
    test_association->iv[test_association->iv_len - 1] = 1;

    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);

    memset(test_association->iv, 0, test_association->iv_len);
    memset(&tc_sdls_processed_frame, 0, sizeof(uint8_t) * TC_SIZE);
    process_len = enc_frame_len;
    return_val  = Crypto_TC_ProcessSecurity(ptr_enc_frame, &process_len, &tc_sdls_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);

    // GMAC uses the ekid key, so its state is checked although est is 0
    key_if->get_key(130)->key_state = KEY_DEACTIVATED;
    memset(test_association->iv, 0, test_association->iv_len);
    process_len = enc_frame_len;
    return_val  = Crypto_TC_ProcessSecurity(ptr_enc_frame, &process_len, &tc_sdls_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_STATE_INVALID, return_val);

    Crypto_Shutdown();
    free(raw_tc_sdls_ping_b);
    free(ptr_enc_frame);
}

/**
 * @brief Unit Test: Nominal Authorized Encryption With Partial IV Rollover, increment static IV
 **/
UTEST(TC_APPLY_SECURITY, HAPPY_PATH_APPLY_NONTRANSMITTED_INCREMENTING_IV_ROLLOVER)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Init_TC_Unit_Test();
    char *raw_tc_sdls_ping_h = "20030015000080d2c70008197f0b00310000b1fe3128";
    char *raw_tc_sdls_ping_b = NULL;

    char *new_iv_h = "FFFFFFFFFFFC";
    char *new_iv_b = NULL;

    char *expected_iv_h = "000000000001000000000001";
    char *expected_iv_b = NULL;

    int raw_tc_sdls_ping_len = 0;
    int new_iv_len           = 0;
    int expected_iv_len      = 0;

    SaInterface sa_if = get_sa_interface_inmemory();

    hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);
    hex_conversion(new_iv_h, &new_iv_b, &new_iv_len);
    hex_conversion(expected_iv_h, &expected_iv_b, &expected_iv_len);
    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;

    int32_t return_val = CRYPTO_LIB_ERROR;

    SecurityAssociation_t *test_association;
    // Expose the SADB Security Association for test edits.
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;
    sa_if->sa_get_from_spi(4, &test_association);
    test_association->gvcid_blk.vcid = 0;
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->ekid           = 130;
    test_association->shivf_len      = 6;
    test_association->iv_len         = 12;
    test_association->arsn_len       = 0;
    memcpy(test_association->iv + (test_association->iv_len - test_association->shivf_len), new_iv_b, new_iv_len);

    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    free(ptr_enc_frame);
    ptr_enc_frame = NULL;
    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    free(ptr_enc_frame);
    ptr_enc_frame = NULL;
    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    free(ptr_enc_frame);
    ptr_enc_frame = NULL;
    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    free(ptr_enc_frame);
    ptr_enc_frame = NULL;
    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    for (int i = 0; i < test_association->iv_len; i++)
    {
        printf("[%d] Truth: %02x, Actual: %02x\n", i, expected_iv_b[i], *(test_association->iv + i));
        ASSERT_EQ(expected_iv_b[i], *(test_association->iv + i));
    }

    Crypto_Shutdown();
    free(raw_tc_sdls_ping_b);
    free(ptr_enc_frame);
    free(new_iv_b);
    free(expected_iv_b);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
}

/**
 * @brief Unit Test: Nominal Authorized Encryption With Partial IV Rollover, Static IV
 **/
UTEST(TC_APPLY_SECURITY, HAPPY_PATH_APPLY_STATIC_IV_ROLLOVER)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_FALSE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0); Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 1, TC_HAS_FECF,
    // TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024, AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 1;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    char *raw_tc_sdls_ping_h = "20030015000080d2c70008197f0b00310000b1fe3128";
    char *raw_tc_sdls_ping_b = NULL;

    char *new_iv_h = "FFFFFFFFFFFC";
    char *new_iv_b = NULL;

    char *expected_iv_h = "000000000000000000000001";
    char *expected_iv_b = NULL;

    int raw_tc_sdls_ping_len = 0;
    int new_iv_len           = 0;
    int expected_iv_len      = 0;

    SaInterface sa_if = get_sa_interface_inmemory();

    hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);
    hex_conversion(new_iv_h, &new_iv_b, &new_iv_len);
    hex_conversion(expected_iv_h, &expected_iv_b, &expected_iv_len);
    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;

    int32_t return_val = CRYPTO_LIB_ERROR;

    SecurityAssociation_t *test_association;
    // Expose the SADB Security Association for test edits.
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;
    sa_if->sa_get_from_spi(4, &test_association);
    test_association->gvcid_blk.vcid = 0;
    test_association->ekid           = 130;
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->shivf_len      = 6;
    test_association->iv_len         = 12;
    test_association->arsn_len       = 0;
    printf("TEST ASSOCIATION IV_LEN: %d\n", test_association->iv_len);
    sa_if->sa_get_from_spi(4, &test_association);
    memcpy(test_association->iv + (test_association->iv_len - test_association->shivf_len), new_iv_b, new_iv_len);
    printf("IV:\n");
    for (int i = 0; i < test_association->iv_len; i++)
    {
        printf("%02x ", *(test_association->iv + i));
    }
    printf("\n");

    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    free(ptr_enc_frame);
    ptr_enc_frame = NULL;
    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    free(ptr_enc_frame);
    ptr_enc_frame = NULL;
    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    free(ptr_enc_frame);
    ptr_enc_frame = NULL;
    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    free(ptr_enc_frame);
    ptr_enc_frame = NULL;
    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    for (int i = 0; i < test_association->iv_len; i++)
    {
        printf("[%d] Truth: %02x, Actual: %02x\n", i, expected_iv_b[i], *(test_association->iv + i));
        ASSERT_EQ(expected_iv_b[i], *(test_association->iv + i));
    }

    Crypto_Shutdown();
    free(raw_tc_sdls_ping_b);
    free(ptr_enc_frame);
    free(new_iv_b);
    free(expected_iv_b);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
}

/**
 * @brief Unit Test: Nominal Authorized Encryption With Partial ARSN Rollover, increment static ARSN
 **/
UTEST(TC_APPLY_SECURITY, HAPPY_PATH_APPLY_NONTRANSMITTED_INCREMENTING_ARSN_ROLLOVER)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Init_TC_Unit_Test();
    char *raw_tc_sdls_ping_h = "20030015000080d2c70008197f0b00310000b1fe3128";
    char *raw_tc_sdls_ping_b = NULL;

    char *new_arsn_h = "05FFFC";
    char *new_arsn_b = NULL;

    char *expected_arsn_h = "060001";
    char *expected_arsn_b = NULL;

    int raw_tc_sdls_ping_len = 0;
    int new_arsn_len         = 0;
    int expected_arsn_len    = 0;

    SaInterface sa_if = get_sa_interface_inmemory();

    hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);
    hex_conversion(new_arsn_h, &new_arsn_b, &new_arsn_len);
    hex_conversion(expected_arsn_h, &expected_arsn_b, &expected_arsn_len);
    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;

    int32_t return_val = CRYPTO_LIB_ERROR;

    SecurityAssociation_t *test_association;
    // Expose the SADB Security Association for test edits.
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;
    sa_if->sa_get_from_spi(4, &test_association);
    test_association->gvcid_blk.vcid = 0;
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->shivf_len      = 0;
    test_association->iv_len         = 0;
    test_association->est            = 0;
    test_association->ast            = 1;
    test_association->ecs_len        = 1;
    test_association->ecs            = CRYPTO_CIPHER_NONE;
    test_association->acs_len        = 1;
    test_association->acs            = CRYPTO_MAC_CMAC_AES256;
    test_association->arsn_len       = 3;
    test_association->shsnf_len      = 2;
    memcpy(test_association->arsn, (uint8_t *)new_arsn_b, new_arsn_len);
    // This TA was originally setup for AESGCM, need to specify an akid so we can use it for a MAC
    test_association->akid = 130;

    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
    free(ptr_enc_frame);
    ptr_enc_frame = NULL;
    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
    free(ptr_enc_frame);
    ptr_enc_frame = NULL;
    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
    free(ptr_enc_frame);
    ptr_enc_frame = NULL;
    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
    free(ptr_enc_frame);
    ptr_enc_frame = NULL;
    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);

    printf("Expected ARSN:\n");
    Crypto_hexprint(expected_arsn_b, expected_arsn_len);
    printf("Actual SA ARSN:\n");
    Crypto_hexprint(test_association->arsn, test_association->arsn_len);

    for (int i = 0; i < test_association->arsn_len; i++)
    {
        printf("[%d] Truth: %02x, Actual: %02x\n", i, expected_arsn_b[i], *(test_association->arsn + i));
        ASSERT_EQ(expected_arsn_b[i], *(test_association->arsn + i));
    }
    // Must shutdown after checking test_association ARSN since that will get freed!
    Crypto_Shutdown();
    free(raw_tc_sdls_ping_b);
    free(ptr_enc_frame);
    free(new_arsn_b);
    free(expected_arsn_b);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
}

/**
 * @brief Unit Test: Bad Spacecraft ID
 * This should pass the flawed hex string, and return CRYPTO_LIB_ERR_INVALID_SCID
 * Bad Space Craft ID.  This should pass the flawed .dat file, and return MANAGED_PARAMETERS_FOR_GVCID_NOT_FOUND
 **/
UTEST(TC_APPLY_SECURITY, BAD_SPACE_CRAFT_ID)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Init_TC_Unit_Test();
    char *raw_tc_sdls_ping_bad_scid_h   = "20010015000080d2c70008197f0b00310000b1fe3128";
    char *raw_tc_sdls_ping_bad_scid_b   = NULL;
    int   raw_tc_sdls_ping_bad_scid_len = 0;

    hex_conversion(raw_tc_sdls_ping_bad_scid_h, &raw_tc_sdls_ping_bad_scid_b, &raw_tc_sdls_ping_bad_scid_len);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;

    int32_t return_val = Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_bad_scid_b, raw_tc_sdls_ping_bad_scid_len,
                                                 &ptr_enc_frame, &enc_frame_len);
    free(raw_tc_sdls_ping_bad_scid_b);
    free(ptr_enc_frame);
    Crypto_Shutdown();
    ASSERT_EQ(MANAGED_PARAMETERS_FOR_GVCID_NOT_FOUND, return_val);
}

/**
 * @brief Unit Test: Bad Virtual Channel ID
 * This will be passed a flawed hex string with an invalid virtual channel ID.  CRYPTO_LIB_ERR_INVALID_VCID should be
 *returned.
 **/
UTEST(TC_APPLY_SECURITY, BAD_VIRTUAL_CHANNEL_ID)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Init_TC_Unit_Test();
    char *raw_tc_sdls_ping_bad_vcid_h   = "20032015000080d2c70008197f0b00310000b1fe3128";
    char *raw_tc_sdls_ping_bad_vcid_b   = NULL;
    int   raw_tc_sdls_ping_bad_vcid_len = 0;

    hex_conversion(raw_tc_sdls_ping_bad_vcid_h, &raw_tc_sdls_ping_bad_vcid_b, &raw_tc_sdls_ping_bad_vcid_len);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;
    int32_t  return_val    = CRYPTO_LIB_ERROR;

    return_val = Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_bad_vcid_b, raw_tc_sdls_ping_bad_vcid_len,
                                         &ptr_enc_frame, &enc_frame_len);
    free(raw_tc_sdls_ping_bad_vcid_b);
    free(ptr_enc_frame);
    Crypto_Shutdown();
    ASSERT_EQ(MANAGED_PARAMETERS_FOR_GVCID_NOT_FOUND, return_val);
}

/**
 * @brief Unit Test: Null Buffer -> TC_ApplySecurity
 * Tests how ApplySecurity function handles a null buffer.  Should reject functionality, and return
 *CRYPTO_LIB_ERR_NULL_BUFFER
 **/
UTEST(TC_APPLY_SECURITY, NULL_BUFFER)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Init_TC_Unit_Test();
    long     buffer_size   = 0;
    uint8_t *buffer        = NULL;
    uint16_t buffer_size_i = (uint16_t)buffer_size;

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;
    int32_t  return_val    = -1;

    return_val = Crypto_TC_ApplySecurity(buffer, buffer_size_i, &ptr_enc_frame, &enc_frame_len);

    Crypto_Shutdown();
    ASSERT_EQ(CRYPTO_LIB_ERR_NULL_BUFFER, return_val);
}

// TODO:
/*  What should be returned if something goes wrong with Control Command Flag?
    Should a NULL pointer be returned....The original pointer?
    We need to decide on this functionality and write a test for this
*/

/*
 * @brief Unit Test: Test that frame sizes violate the spec max and the managed parameter max
 **/
UTEST(TC_APPLY_SECURITY, INVALID_FRAME_SIZE)
{
    remove("sa_save_file.bin");
    int32_t status = CRYPTO_LIB_ERROR;
    // uint8_t *ptr_enc_frame = NULL;
    // uint16_t enc_frame_len = 0;
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_TRUE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 4,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 0, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    status = Crypto_Init();
    ASSERT_EQ(CRYPTO_MANAGED_PARAM_CONFIGURATION_NOT_COMPLETE, status);

    // char *test_frame_pt_h = "2003001c00ff000100001980d03e000a197f0b000300020093d4ba21c4";
    // char *long_frame_pt_h =
    //     "200307FF00ff00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    //     "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    //     "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    //     "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    //     "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    //     "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    //     "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    //     "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    //     "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    //     "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    //     "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    //     "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    //     "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    //     "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    //     "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    //     "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    //     "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    //     "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    //     "000000000000000000000000000000000000000000000000000000000000000021c4";
    // uint8_t *test_frame_pt_b, *long_frame_pt_b    = NULL;
    // int      test_frame_pt_len, long_frame_pt_len = 0;

    // // Expose/setup SAs for testing
    // SecurityAssociation_t *test_association;
    // sa_if->sa_get_from_spi(1, &test_association);
    // test_association->arsn_len  = 0;
    // test_association->shsnf_len = 0;

    // // Convert input test frame
    // hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);
    // // Should fail, as frame length violates the managed parameter
    // status = Crypto_TC_ApplySecurity(test_frame_pt_b, test_frame_pt_len, &ptr_enc_frame, &enc_frame_len);
    // ASSERT_EQ(CRYPTO_LIB_ERR_TC_FRAME_SIZE_EXCEEDS_MANAGED_PARAM_MAX_LIMIT, status);

    // // Expose/setup SAs for testing
    // test_association->sa_state = SA_NONE;
    // sa_if->sa_get_from_spi(4, &test_association);
    // test_association->arsn_len       = 0;
    // test_association->shsnf_len      = 0;
    // test_association->sa_state       = SA_OPERATIONAL;
    // test_association->ekid           = 130;
    // test_association->gvcid_blk.vcid = 1;
    // // Reset Managed Parameters for this channel to  an invalid maximum
    // // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 1, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 2047,
    // // AOS_NO_FHEC, AOS_NO_IZ, 0);
    // TCGvcidManagedParameters_t TC_UT_Managed_Parameters_Reset = {0,    0x0003, 1, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS,
    //                                                              2047, 1};
    // Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters_Reset);
    // // Convert input test frame
    // hex_conversion(long_frame_pt_h, (char **)&long_frame_pt_b, &long_frame_pt_len);
    // // Should fail, as frame length violates the spec max
    // status = Crypto_TC_ApplySecurity(long_frame_pt_b, long_frame_pt_len, &ptr_enc_frame, &enc_frame_len);
    // free(test_frame_pt_b);
    // free(long_frame_pt_b);
    Crypto_Shutdown();
    // ASSERT_EQ(CRYPTO_LIB_ERR_TC_FRAME_SIZE_EXCEEDS_SPEC_LIMIT, status);
}

UTEST(TC_APPLY_SECURITY, ERROR_TC_INPUT_FRAME_TOO_SHORT_FOR_SPEC)
{
    remove("sa_save_file.bin");
    int32_t  status        = CRYPTO_LIB_SUCCESS;
    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_TRUE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 4,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    char    *test_frame_pt_h   = "2003001c";
    uint8_t *test_frame_pt_b   = NULL;
    int      test_frame_pt_len = 0;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->arsn_len  = 0;
    test_association->shsnf_len = 0;

    // Convert input test frame
    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);
    // Should fail, as frame length violates the managed parameter
    status = Crypto_TC_ApplySecurity(test_frame_pt_b, test_frame_pt_len, &ptr_enc_frame, &enc_frame_len);
    ASSERT_EQ(CRYPTO_LIB_ERR_INPUT_FRAME_TOO_SHORT_FOR_TC_STANDARD, status);
    free(test_frame_pt_b);
    Crypto_Shutdown();
}

UTEST(TC_APPLY_SECURITY, ERROR_TC_INPUT_FRAME_TOO_SHORT_FOR_SPECIFIED_FRAME_LENGTH_HEADER)
{
    remove("sa_save_file.bin");
    int32_t  status        = CRYPTO_LIB_SUCCESS;
    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_TRUE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 4,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    char    *test_frame_pt_h   = "2003001c00000002ff";
    uint8_t *test_frame_pt_b   = NULL;
    int      test_frame_pt_len = 0;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->arsn_len  = 0;
    test_association->shsnf_len = 0;

    // Convert input test frame
    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);
    // Should fail, as frame length violates the managed parameter
    status = Crypto_TC_ApplySecurity(test_frame_pt_b, test_frame_pt_len, &ptr_enc_frame, &enc_frame_len);
    ASSERT_EQ(CRYPTO_LIB_ERR_INPUT_FRAME_LENGTH_SHORTER_THAN_FRAME_HEADERS_LENGTH, status);
    free(test_frame_pt_b);
    Crypto_Shutdown();
}

/**
 * @brief Unit Test: Encryption CBC 1 Byte of padding
 **/
UTEST(TC_APPLY_SECURITY, ENC_CBC_1BP)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_TRUE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_NO_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    int32_t return_val = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);

    char *raw_tc_sdls_ping_h = "2003001500"                          // header
                               "BBCCBBCCBBCCBBCCBBCCBBCCBBCCBB0000"; // data
    char       *raw_tc_sdls_ping_b   = NULL;
    int         raw_tc_sdls_ping_len = 0;
    SaInterface sa_if                = get_sa_interface_inmemory();

    hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;

    SecurityAssociation_t *test_association;
    // Expose the SADB Security Association for test edits.
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;
    sa_if->sa_get_from_spi(4, &test_association);

    test_association->sa_state   = SA_OPERATIONAL;
    test_association->ekid       = 1;
    test_association->shivf_len  = 12;
    test_association->iv_len     = 12;
    test_association->arsn_len   = 0;
    test_association->est        = 1;
    test_association->ast        = 0;
    test_association->stmacf_len = 0;
    test_association->shplf_len  = 1;
    test_association->ecs_len    = 1;
    test_association->ecs        = CRYPTO_CIPHER_AES256_CBC;
    test_association->abm_len    = 1024;

    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);

    char    *truth_data_h = "2003002500000400000000000000000000000001F2AD08BA95C416B6FE027921DB78758D4C06";
    uint8_t *truth_data_b = NULL;
    int      truth_data_l = 0;

    hex_conversion(truth_data_h, (char **)&truth_data_b, &truth_data_l);
    // printf("Encrypted Frame:\n");
    for (int i = 0; i < enc_frame_len; i++)
    {
        printf("%02x", ptr_enc_frame[i]);
        ASSERT_EQ(ptr_enc_frame[i], truth_data_b[i]);
    }
    // printf("\n");

    Crypto_Shutdown();
    free(truth_data_b);
    free(raw_tc_sdls_ping_b);
    free(ptr_enc_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
}

/**
 * @brief Unit Test: Encryption CBC 16 Bytes of padding
 **/
UTEST(TC_APPLY_SECURITY, ENC_CBC_16BP)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_TRUE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0); Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 1, TC_HAS_FECF,
    // TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024, AOS_NO_FHEC, AOS_NO_IZ, 0); Crypto_Config_Add_Gvcid_Managed_Parameter(0,
    // 0x0003, 2, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024, AOS_NO_FHEC, AOS_NO_IZ, 0);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 3, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 1;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 2;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 3;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);

    int32_t return_val = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);

    char       *raw_tc_sdls_ping_h   = "20030017000080d2c70008197f0b00310000000000003128";
    char       *raw_tc_sdls_ping_b   = NULL;
    int         raw_tc_sdls_ping_len = 0;
    SaInterface sa_if                = get_sa_interface_inmemory();

    hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;

    SecurityAssociation_t *test_association;
    // Expose the SADB Security Association for test edits.
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;
    sa_if->sa_get_from_spi(4, &test_association);
    printf("SPI: %d\n", test_association->spi);
    test_association->sa_state   = SA_OPERATIONAL;
    test_association->ast        = 0;
    test_association->iv_len     = 16;
    test_association->shplf_len  = 1;
    test_association->ecs        = CRYPTO_CIPHER_AES256_CBC;
    test_association->ekid       = 130;
    test_association->stmacf_len = 0;
    test_association->arsn_len   = 0;
    sa_if->sa_get_from_spi(4, &test_association);
    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);

    char *truth_data_h = "200300360000000400000000000000000000000010341FCD0C33C83D836E22CDE670697CD1A53B3279FD57A84861A"
                         "96C578CB47A6274BA";
    uint8_t *truth_data_b = NULL;
    int      truth_data_l = 0;

    hex_conversion(truth_data_h, (char **)&truth_data_b, &truth_data_l);
    for (int i = 0; i < enc_frame_len; i++)
    {
        ASSERT_EQ(ptr_enc_frame[i], truth_data_b[i]);
    }
    printf("\n");

    Crypto_Shutdown();
    free(raw_tc_sdls_ping_b);
    free(ptr_enc_frame);
    free(truth_data_b);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
}

/**
 * @brief Unit Test: Nominal Encryption CBC
 *                      Frame is max size for this test.  Any encrypted data of length greater than 1007 bytes,
 *                      will cause frame length exception.
 **/
UTEST(TC_APPLY_SECURITY, ENC_CBC_FRAME_MAX)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_TRUE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0); Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 1, TC_HAS_FECF,
    // TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024, AOS_NO_FHEC, AOS_NO_IZ, 0); Crypto_Config_Add_Gvcid_Managed_Parameter(0,
    // 0x0003, 2, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024, AOS_NO_FHEC, AOS_NO_IZ, 0);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 3, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 1;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 2;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 3;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);

    int32_t return_val = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);

    char *raw_tc_sdls_ping_h =
        "200303E3000080d2c70008197f0b0031000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000b1fed255";
    char       *raw_tc_sdls_ping_b   = NULL;
    int         raw_tc_sdls_ping_len = 0;
    SaInterface sa_if                = get_sa_interface_inmemory();

    hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;

    SecurityAssociation_t *test_association;
    // Expose the SADB Security Association for test edits.
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;
    sa_if->sa_get_from_spi(4, &test_association);
    test_association->ekid       = 130;
    test_association->shivf_len  = 16;
    test_association->iv_len     = 16;
    test_association->shplf_len  = 1;
    test_association->ecs        = CRYPTO_CIPHER_AES256_CBC;
    test_association->sa_state   = SA_OPERATIONAL;
    test_association->ast        = 0;
    test_association->arsn_len   = 0;
    test_association->stmacf_len = 0;
    sa_if->sa_get_from_spi(4, &test_association);
    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);

    Crypto_Shutdown();
    free(raw_tc_sdls_ping_b);
    free(ptr_enc_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
}

/**
 * @brief Unit Test: Encryption CBC
 *                      Frame is 1 byte too large for this test.  Any encrypted data of length greater than 1007 bytes,
 *                      will cause frame length exception.
 **/
UTEST(TC_APPLY_SECURITY, ENC_CBC_FRAME_TOO_BIG)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_TRUE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0); Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 1, TC_HAS_FECF,
    // TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024, AOS_NO_FHEC, AOS_NO_IZ, 0); Crypto_Config_Add_Gvcid_Managed_Parameter(0,
    // 0x0003, 2, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024, AOS_NO_FHEC, AOS_NO_IZ, 0);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 3, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 1;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 2;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 3;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    int32_t return_val = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);

    char *raw_tc_sdls_ping_h =
        "200303F7000080d2c70008197f0b0031000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000b1fed255";
    char       *raw_tc_sdls_ping_b   = NULL;
    int         raw_tc_sdls_ping_len = 0;
    SaInterface sa_if                = get_sa_interface_inmemory();

    hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;

    SecurityAssociation_t *test_association;
    // Expose the SADB Security Association for test edits.
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;
    sa_if->sa_get_from_spi(4, &test_association);
    test_association->ekid       = 130;
    test_association->shivf_len  = 16;
    test_association->iv_len     = 16;
    test_association->shplf_len  = 1;
    test_association->ecs        = CRYPTO_CIPHER_AES256_CBC;
    test_association->sa_state   = SA_OPERATIONAL;
    test_association->ast        = 0;
    test_association->arsn_len   = 0;
    test_association->stmacf_len = 0;
    sa_if->sa_get_from_spi(4, &test_association);
    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);

    Crypto_Shutdown();
    free(raw_tc_sdls_ping_b);
    free(ptr_enc_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_TC_FRAME_SIZE_EXCEEDS_SPEC_LIMIT, return_val);
}

// Verify Payload against truth data, not just return val of methods
UTEST(TC_APPLY_SECURITY, ENC_CBC_1BP_1)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_TRUE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    int32_t return_val = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);

    char *raw_tc_sdls_ping_h   = "20030016000080d2c70008197f0b0031000000b1fe3128";
    char *raw_tc_sdls_ping_b   = NULL;
    int   raw_tc_sdls_ping_len = 0;

    hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;

    SecurityAssociation_t *test_association;
    // Expose the SADB Security Association for test edits.
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;
    sa_if->sa_get_from_spi(4, &test_association);
    printf("SPI: %d\n", test_association->spi);
    test_association->sa_state  = SA_OPERATIONAL;
    test_association->ekid      = 130;
    test_association->ecs       = CRYPTO_CIPHER_AES256_CBC;
    test_association->ast       = 0;
    test_association->arsn_len  = 0;
    test_association->shplf_len = 1;
    test_association->iv_len    = 12;
    test_association->shivf_len = 12;

    sa_if->sa_setIV(test_association->spi, "FFEEDDCCBBAA");

    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);

    char *truth_data_h = "2003003600000004000000000000ffeeddccbbaa01db7cd0cea536980f6af1bbfc4ec0d7050000000000000000000"
                         "00000000000005FC0";
    uint8_t *truth_data_b = NULL;
    int      truth_data_l = 0;

    hex_conversion(truth_data_h, (char **)&truth_data_b, &truth_data_l);
    for (int i = 0; i < enc_frame_len; i++)
    {
        printf("%02x", ptr_enc_frame[i]);
        ASSERT_EQ(ptr_enc_frame[i], truth_data_b[i]);
    }
    printf("\n");

    Crypto_Shutdown();
    free(truth_data_b);
    free(raw_tc_sdls_ping_b);
    free(ptr_enc_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
}

// If using CBC, libgcrypt, in memory SA,
// expect CBC to fail if NULL IV
UTEST(TC_APPLY_SECURITY, ENC_CBC_NULL_IV)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_CRYPTO_MODULE);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_TRUE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 1;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 2;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 3;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    int32_t return_val = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);

    char *raw_tc_sdls_ping_h   = "20030016000080d2c70008197f0b0031000000b1fe3128";
    char *raw_tc_sdls_ping_b   = NULL;
    int   raw_tc_sdls_ping_len = 0;

    char *new_iv_h = "FFEEDDCCBBAA";

    SaInterface sa_if = get_sa_interface_inmemory();

    hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;

    SecurityAssociation_t *test_association;
    // Expose the SADB Security Association for test edits.
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;
    sa_if->sa_get_from_spi(4, &test_association);
    printf("SPI: %d\n", test_association->spi);
    test_association->sa_state  = SA_OPERATIONAL;
    test_association->ast       = 0;
    test_association->arsn_len  = 0;
    test_association->iv_len    = 0;
    test_association->shivf_len = 0;
    test_association->ecs       = CRYPTO_CIPHER_AES256_CBC;
    test_association->shplf_len = 1;
    sa_if->sa_setIV(test_association->spi, new_iv_h);
    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);

    char    *truth_data_h = "200300260000000BFFEEDDCCBBAA00000000000001BD8722C9D22E0CB109AC402748F672067D37";
    uint8_t *truth_data_b = NULL;
    int      truth_data_l = 0;

    hex_conversion(truth_data_h, (char **)&truth_data_b, &truth_data_l);
    // printf("Encrypted Frame:\n");
    for (int i = 0; i < enc_frame_len; i++)
    {
        printf("%02x -> %02x \n", ptr_enc_frame[i], truth_data_b[i]);
        ASSERT_EQ(ptr_enc_frame[i], truth_data_b[i]);
    }
    // printf("\n");

    Crypto_Shutdown();
    free(truth_data_b);
    free(raw_tc_sdls_ping_b);
    free(ptr_enc_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_NULL_IV, return_val);
}

// IV not NULL, but SHIVF len>0
UTEST(TC_APPLY_SECURITY, CBC_NULL_IV_W_IVH)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_CRYPTO_MODULE);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_TRUE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 1;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 2;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 3;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    int32_t return_val = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);

    char *raw_tc_sdls_ping_h   = "20030016000080d2c70008197f0b0031000000b1fe3128";
    char *raw_tc_sdls_ping_b   = NULL;
    int   raw_tc_sdls_ping_len = 0;

    char *new_iv_h = "FFEEDDCCBBAA";

    SaInterface sa_if = get_sa_interface_inmemory();

    hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);

    uint8_t  enc_frame[2048];
    uint8_t *ptr_enc_frame = &enc_frame[0];
    uint16_t enc_frame_len = 0;

    SecurityAssociation_t *test_association;
    // Expose the SADB Security Association for test edits.
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;
    sa_if->sa_get_from_spi(4, &test_association);
    printf("SPI: %d\n", test_association->spi);
    test_association->sa_state  = SA_OPERATIONAL;
    test_association->ast       = 0;
    test_association->ekid      = 130;
    test_association->shplf_len = 1;
    test_association->ecs       = CRYPTO_CIPHER_AES256_CBC;
    test_association->arsn_len  = 0;
    test_association->iv_len    = 16;
    test_association->shivf_len = 16;
    sa_if->sa_setIV(test_association->spi, new_iv_h);

    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);

    ASSERT_EQ(CRYPTO_LIB_ERR_NULL_IV, return_val);

    char    *truth_data_h = "200300260000000BFFEEDDCCBBAA00000000000001BD8722C9D22E0CB109AC402748F672067D37";
    uint8_t *truth_data_b = NULL;
    int      truth_data_l = 0;

    hex_conversion(truth_data_h, (char **)&truth_data_b, &truth_data_l);

    printf("Received Encrypted Frame of length %d bytes:\n\t", enc_frame_len);
    for (int i = 0; i < enc_frame_len; i++)
    {
        printf("%02x -> %02x ", ptr_enc_frame[i], truth_data_b[i]);
        ASSERT_EQ(ptr_enc_frame[i], truth_data_b[i]);
    }
    printf("\n");

    Crypto_Shutdown();
    free(truth_data_b);
    free(raw_tc_sdls_ping_b);
}

/*
 * @brief: Unit Test: Verify plaintext with an ARSN places bytes appropriately.
 * Use a full length verification of all bytes. Exists due to found bug.
 * Removed due to ARSN not compatible with ast = 0.
 */
// UTEST(TC_APPLY_SECURITY, PLAINTEXT_W_ARSN)
// {
//     remove("sa_save_file.bin");
//     // Setup & Initialize CryptoLib
//     Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
//                             IV_INTERNAL);
//     Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR,
//     TC_IGNORE_ANTI_REPLAY_FALSE,
//                      TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_TRUE, TC_CHECK_FECF_TRUE, 0x3F,
//                      SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
//     // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_NO_SEGMENT_HDRS, TC_OCF_NA, 1024,
//     // AOS_NO_FHEC, AOS_NO_IZ, 0);
//     TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_NO_SEGMENT_HDRS, 1024, 1};
//     Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
//     int status = Crypto_Init();
//     ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
//     // Test string
//     char *raw_tc_sdls_ping_h   = "20030019001980D2C9000E197F0B001B0004000400003040D95E";
//     char *raw_tc_sdls_ping_b   = NULL;
//     int   raw_tc_sdls_ping_len = 0;

//     hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);

//     uint8_t *ptr_enc_frame = NULL;
//     uint16_t enc_frame_len = 0;
//     int32_t  return_val    = CRYPTO_LIB_ERROR;

//     SecurityAssociation_t *test_association;
//     sa_if->sa_get_from_spi(1, &test_association);
//     test_association->arsn_len  = 2;
//     test_association->shsnf_len = 2;
//     test_association->arsn[0]   = 0xDE;
//     test_association->arsn[1]   = 0xAD;

//     return_val =
//         Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);

//     char    *truth_data_h = "20030029000001000000000000000000000000DEAD1980D2C9000E197F0B001B0004000400003040DF99";
//     uint8_t *truth_data_b = NULL;
//     int      truth_data_l = 0;

//     hex_conversion(truth_data_h, (char **)&truth_data_b, &truth_data_l);
//     // printf("Encrypted Frame:\n");
//     for (int i = 0; i < enc_frame_len; i++)
//     {
//         printf("%02x -> %02x ", ptr_enc_frame[i], truth_data_b[i]);
//         ASSERT_EQ(ptr_enc_frame[i], truth_data_b[i]);
//     }

//     Crypto_Shutdown();
//     free(truth_data_b);
//     free(ptr_enc_frame);
//     free(raw_tc_sdls_ping_b);
//     ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
// }

UTEST(TC_APPLY_SECURITY, TC_KEY_STATE_TEST)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_TRUE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_NO_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_NO_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    // Test string
    char *raw_tc_sdls_ping_h   = "20030015000080d2c70008197f0b00310000b1fe3128";
    char *raw_tc_sdls_ping_b   = NULL;
    int   raw_tc_sdls_ping_len = 0;

    hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;
    int32_t  return_val    = CRYPTO_LIB_ERROR;

    SecurityAssociation_t *test_association;
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_KEYED;
    sa_if->sa_get_from_spi(4, &test_association);
    test_association->sa_state = SA_OPERATIONAL;
    test_association->ekid     = 130;

    crypto_key_t *ekp = NULL;
    ekp               = key_if->get_key(test_association->ekid);
    ekp->key_state    = KEY_DEACTIVATED;

    crypto_key_t *akp = NULL;
    akp               = key_if->get_key(test_association->akid);
    akp->key_state    = KEY_DEACTIVATED;

    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);

    Crypto_Shutdown();
    free(ptr_enc_frame);
    free(raw_tc_sdls_ping_b);
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_STATE_INVALID, return_val);
}

UTEST(TC_APPLY_SECURITY, TC_HEAP_BUFFER_OVERFLOW_TEST)
{
    remove("sa_save_file.bin");
    int status = CRYPTO_LIB_SUCCESS;
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_TRUE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_NO_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {1, 0x0003, 0, TC_NO_FECF, TC_NO_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    // Test string
    char *test_frame_pt_h   = "6403000000";
    char *test_frame_pt_b   = NULL;
    int   test_frame_pt_len = 0;

    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;
    int32_t  return_val    = CRYPTO_LIB_ERROR;

    return_val = Crypto_TC_ApplySecurity((uint8_t *)test_frame_pt_b, test_frame_pt_len, &ptr_enc_frame, &enc_frame_len);

    Crypto_Shutdown();
    free(test_frame_pt_b);
    ASSERT_EQ(CRYPTO_LIB_ERR_TC_FRAME_LENGTH_MISMATCH, return_val);
}

UTEST(TC_APPLY_SECURITY, TC_HEAP_BUFFER_OVERFLOW_TEST_2)
{
    remove("sa_save_file.bin");
    int status = CRYPTO_LIB_SUCCESS;
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_TRUE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_NO_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    // Test string
    char *test_frame_pt_h   = "20030006190031FA2A79206F7F0DAD55CE54899DD37FA6D007B4E86DB4E86DA4B4E867";
    char *test_frame_pt_b   = NULL;
    int   test_frame_pt_len = 0;

    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;
    int32_t  return_val    = CRYPTO_LIB_ERROR;

    return_val = Crypto_TC_ApplySecurity((uint8_t *)test_frame_pt_b, test_frame_pt_len, &ptr_enc_frame, &enc_frame_len);

    Crypto_Shutdown();
    free(test_frame_pt_b);
    ASSERT_EQ(CRYPTO_LIB_ERR_TC_FRAME_LENGTH_MISMATCH, return_val);
}

UTEST(TC_APPLY_SECURITY, TC_HEAP_BUFFER_OVERFLOW_TEST_IV)
{
    remove("sa_save_file.bin");
    int status = CRYPTO_LIB_SUCCESS;
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_TRUE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_NO_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    // Test string
    char *test_frame_pt_h   = "20030009dec000000000";
    char *test_frame_pt_b   = NULL;
    int   test_frame_pt_len = 0;

    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;
    int32_t  return_val    = CRYPTO_LIB_ERROR;

    return_val = Crypto_TC_ApplySecurity((uint8_t *)test_frame_pt_b, test_frame_pt_len, &ptr_enc_frame, &enc_frame_len);

    Crypto_Shutdown();
    free(test_frame_pt_b);
    free(ptr_enc_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
}

UTEST(TC_APPLY_SECURITY, NULL_IV_INTERNAL)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_TRUE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_NO_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_NO_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    // Test string
    char *raw_tc_sdls_ping_h   = "20030019001980D2C9000E197F0B001B0004000400003040D95E";
    char *raw_tc_sdls_ping_b   = NULL;
    int   raw_tc_sdls_ping_len = 0;

    hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;
    int32_t  return_val    = CRYPTO_LIB_ERROR;

    SecurityAssociation_t *test_association;
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->null_iv = IV_NULL_TRUE;

    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);

    ASSERT_EQ(return_val, CRYPTO_LIB_ERR_NULL_IV);

    Crypto_Shutdown();
    free(ptr_enc_frame);
    free(raw_tc_sdls_ping_b);
}

UTEST(TC_APPLY_SECURITY, TWO_BYTE_PADDING)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_TRUE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0); Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 1, TC_HAS_FECF,
    // TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024, AOS_NO_FHEC, AOS_NO_IZ, 0); Crypto_Config_Add_Gvcid_Managed_Parameter(0,
    // 0x0003, 2, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024, AOS_NO_FHEC, AOS_NO_IZ, 0);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 3, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 1;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 2;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 3;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);

    int32_t return_val = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);

    char       *raw_tc_sdls_ping_h   = "20030017000080d2c70008197f0b00310000000000003128";
    char       *raw_tc_sdls_ping_b   = NULL;
    int         raw_tc_sdls_ping_len = 0;
    SaInterface sa_if                = get_sa_interface_inmemory();

    hex_conversion(raw_tc_sdls_ping_h, &raw_tc_sdls_ping_b, &raw_tc_sdls_ping_len);

    uint8_t *ptr_enc_frame = NULL;
    uint16_t enc_frame_len = 0;

    SecurityAssociation_t *test_association;
    // Expose the SADB Security Association for test edits.
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;
    sa_if->sa_get_from_spi(4, &test_association);
    printf("SPI: %d\n", test_association->spi);
    test_association->sa_state   = SA_OPERATIONAL;
    test_association->ast        = 0;
    test_association->iv_len     = 16;
    test_association->shplf_len  = 2;
    test_association->ecs        = CRYPTO_CIPHER_AES256_CBC;
    test_association->ekid       = 130;
    test_association->stmacf_len = 0;
    test_association->arsn_len   = 0;
    sa_if->sa_get_from_spi(4, &test_association);
    return_val =
        Crypto_TC_ApplySecurity((uint8_t *)raw_tc_sdls_ping_b, raw_tc_sdls_ping_len, &ptr_enc_frame, &enc_frame_len);

    char    *truth_data_h = "20030037000000040000000000000000000000000010341FCD0C33C83D836E22CDE670697CD1A53B"
                            "3279FD57A84861A96C578CB47A629426";
    uint8_t *truth_data_b = NULL;
    int      truth_data_l = 0;

    hex_conversion(truth_data_h, (char **)&truth_data_b, &truth_data_l);
    for (int i = 0; i < enc_frame_len; i++)
    {
        ASSERT_EQ(ptr_enc_frame[i], truth_data_b[i]);
    }
    printf("\n");

    Crypto_Shutdown();
    free(raw_tc_sdls_ping_b);
    free(ptr_enc_frame);
    free(truth_data_b);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
}

UTEST_MAIN();
