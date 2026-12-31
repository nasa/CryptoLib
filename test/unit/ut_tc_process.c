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
 *  Unit Tests that make use of TC_ProcessSecurity function on the data.
 **/
#include "ut_tc_process.h"
#include "crypto.h"
#include "crypto_error.h"
#include "crypto_print.h"
#include "sa_interface.h"
#include "utest.h"

/**
 * @brief Exercise the IV window checking logic
 * Test Cases: Replay, outside of window
 **/
UTEST(TC_PROCESS, EXERCISE_IV)
{
    remove("sa_save_file.bin");
    uint8_t *ptr_enc_frame = NULL;
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_TRUE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 1;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 1, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);

    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface   sa_if = get_sa_interface_inmemory();
    crypto_key_t *ekp   = NULL;
    status              = 0;

    // NIST supplied vectors
    // NOTE: Added Transfer Frame header to the plaintext
    char *buffer_nist_key_h = "ef9f9284cf599eac3b119905a7d18851e7e374cf63aea04358586b0f757670f8";
    char *buffer_nist_iv_h  = "b6ac8e4963f49207ffd6374b"; // The last valid IV that was seen by the SA
    char *buffer_replay_h =
        "2003002500FF0009B6AC8E4963F49207FFD6374B1224DFEFB72A20D49E09256908874979DFC1"; // IV is one less than library
                                                                                        // expects
    char *buffer_outside_window_h =
        "2003002500FF0009B6AC8E4963F49207FFD6375C1224DFEFB72A20D49E09256908874979B36E"; // IV is outside the positive
                                                                                        // window
    char *buffer_good_iv_h =
        "2003002500FF0009B6AC8E4963F49207FFD6374C1224DFEFB72A20D49E09256908874979AD6F"; // IV is the next one expected
    char *buffer_good_iv_with_gap_h =
        "2003002500FF0009B6AC8E4963F49207FFD6374F1224DFEFB72A20D49E092569088749799C49"; // IV is valid, but not next one
                                                                                        // expected
    uint8_t *buffer_replay_b, *buffer_outside_window_b, *buffer_good_iv_b, *buffer_good_iv_with_gap_b,
        *buffer_nist_iv_b, *buffer_nist_key_b = NULL;
    int buffer_replay_len, buffer_outside_window_len, buffer_good_iv_len, buffer_good_iv_with_gap_len,
        buffer_nist_iv_len, buffer_nist_key_len = 0;

    // Setup Processed Frame For Decryption
    TC_t *tc_nist_processed_frame;
    tc_nist_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;
    // Deactivate SA 1
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;
    // Activate SA 9
    sa_if->sa_get_from_spi(9, &test_association);
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->est            = 1;
    test_association->ast            = 0;
    test_association->ekid           = 136;
    test_association->shivf_len      = 12;
    test_association->iv_len         = 12;
    test_association->ecs_len        = 1;
    test_association->shplf_len      = 0;
    test_association->arsnw_len      = 1;
    test_association->arsnw          = 5;
    test_association->arsn_len       = 0;
    test_association->shsnf_len      = 0;
    test_association->abm_len        = ABM_SIZE;
    test_association->ecs            = CRYPTO_CIPHER_AES256_GCM;
    test_association->gvcid_blk.tfvn = 0;
    // Insert key into keyring of SA 9
    hex_conversion(buffer_nist_key_h, (char **)&buffer_nist_key_b, &buffer_nist_key_len);
    ekp = key_if->get_key(test_association->ekid);
    memcpy(ekp->value, buffer_nist_key_b, buffer_nist_key_len);
    ekp->key_state = KEY_ACTIVE;

    // Convert frames that will be processed
    hex_conversion(buffer_replay_h, (char **)&buffer_replay_b, &buffer_replay_len);
    hex_conversion(buffer_outside_window_h, (char **)&buffer_outside_window_b, &buffer_outside_window_len);
    hex_conversion(buffer_good_iv_h, (char **)&buffer_good_iv_b, &buffer_good_iv_len);
    hex_conversion(buffer_good_iv_with_gap_h, (char **)&buffer_good_iv_with_gap_b, &buffer_good_iv_with_gap_len);
    // Convert/Set input IV
    hex_conversion(buffer_nist_iv_h, (char **)&buffer_nist_iv_b, &buffer_nist_iv_len);
    memcpy(test_association->iv, buffer_nist_iv_b, buffer_nist_iv_len);

    test_association->gvcid_blk.mapid = 0;
    status = Crypto_TC_ProcessSecurity(buffer_replay_b, &buffer_replay_len, tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_INVALID_MAPID, status);
    test_association->gvcid_blk.mapid = 0x3F;

    // Encryption-only frames do not authenticate their received counter and
    // therefore cannot be used with persistent anti-replay enforcement.
    printf(KGRN "Checking encryption-only anti-replay configuration...\n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_replay_b, &buffer_replay_len, tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_INVALID_SA_CONFIGURATION, status);

    // Expect to fail on counter being too high
    printf(KGRN "Checking replay - using IV outside the window...\n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_outside_window_b, &buffer_outside_window_len, tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_INVALID_SA_CONFIGURATION, status);

    // Encryption-only GCM can be processed when replay-state persistence is
    // explicitly disabled. This keeps success coverage for the valid NIST
    // vectors without allowing unauthenticated IVs to update the SA.
    crypto_config_tc.ignore_anti_replay = TC_IGNORE_ANTI_REPLAY_TRUE;

    // Expect success on valid IV
    printf(KGRN "Checking valid IV... should be able to receive it... \n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_good_iv_b, &buffer_good_iv_len, tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    // Expect success on valid IV within window, but has a gap
    printf(KGRN "Checking valid IV within window... should be able to receive it... \n" RESET);
    status =
        Crypto_TC_ProcessSecurity(buffer_good_iv_with_gap_b, &buffer_good_iv_with_gap_len, tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    // Validate that unauthenticated frames never update persistent IV state.
    printf(KGRN "Verifying IV was not updated...\n" RESET);
    printf("SA IV is now:\t");
    for (int i = 0; i < test_association->shivf_len; i++)
    {
        ASSERT_EQ(*(test_association->iv + i), *(buffer_nist_iv_b + i));
        printf("%02X", *(test_association->iv + i));
    }
    printf("\n");
    Crypto_Shutdown();
    free(buffer_replay_b);
    free(buffer_outside_window_b);
    free(buffer_good_iv_b);
    free(buffer_good_iv_with_gap_b);
    free(ptr_enc_frame);
    free(buffer_nist_iv_b);
    free(buffer_nist_key_b);
    free(tc_nist_processed_frame);
}

/**
 * @brief Exercise authenticated-encryption IV processing with anti-replay enabled
 *
 * Generate an AES-GCM authenticated-encryption frame with the transmit path,
 * then process it from the receiver's preceding IV state.  A valid tag permits
 * the received IV to advance the persistent SA state.
 **/
UTEST(TC_PROCESS, EXERCISE_IV_AUTHENTICATED_ENCRYPTION)
{
    remove("sa_save_file.bin");

    int32_t status = Crypto_Init_TC_Unit_Test();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    SaInterface            sa_if = get_sa_interface_inmemory();
    SecurityAssociation_t *sa_ptr;

    // Select the AES-GCM authenticated-encryption SA for VCID 0.
    sa_if->sa_get_from_spi(1, &sa_ptr);
    sa_ptr->sa_state = SA_NONE;
    sa_if->sa_get_from_spi(4, &sa_ptr);
    sa_ptr->sa_state        = SA_OPERATIONAL;
    sa_ptr->est             = 1;
    sa_ptr->ast             = 1;
    sa_ptr->ecs             = CRYPTO_CIPHER_AES256_GCM;
    sa_ptr->ekid            = 130;
    sa_ptr->shivf_len       = 12;
    sa_ptr->iv_len          = 12;
    sa_ptr->shsnf_len       = 0;
    sa_ptr->arsn_len        = 0;
    sa_ptr->stmacf_len      = 16;
    sa_ptr->abm_len         = ABM_SIZE;
    sa_ptr->gvcid_blk.vcid  = 0;
    sa_ptr->gvcid_blk.mapid = 0;

    uint8_t transmit_iv[MAX_IV_LEN] = {0};
    uint8_t receiver_iv[MAX_IV_LEN] = {0};
    transmit_iv[sa_ptr->iv_len - 1] = 0x4C;
    receiver_iv[sa_ptr->iv_len - 1] = 0x4B;
    memcpy(sa_ptr->iv, transmit_iv, sa_ptr->iv_len);

    char    *raw_frame_h = "20030015000080d2c70008197f0b00310000b1fe3128";
    uint8_t *raw_frame   = NULL;
    int      raw_frame_len;
    hex_conversion(raw_frame_h, (char **)&raw_frame, &raw_frame_len);

    uint8_t *secured_frame     = NULL;
    uint16_t secured_frame_len = 0;
    status                     = Crypto_TC_ApplySecurity(raw_frame, raw_frame_len, &secured_frame, &secured_frame_len);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    const size_t iv_offset = TC_FRAME_HEADER_SIZE + TC_SEGMENT_HDR_SIZE + SPI_LEN;
    ASSERT_EQ(0, memcmp(secured_frame + iv_offset, transmit_iv, sa_ptr->shivf_len));

    // Model the receiving side, which has accepted the immediately preceding IV.
    memcpy(sa_ptr->iv, receiver_iv, sa_ptr->iv_len);

    TC_t *processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);
    memset(processed_frame, 0, sizeof(uint8_t) * TC_SIZE);
    int ingest_len = secured_frame_len;
    status         = Crypto_TC_ProcessSecurity(secured_frame, &ingest_len, processed_frame);

    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    ASSERT_EQ(0, memcmp(sa_ptr->iv, transmit_iv, sa_ptr->iv_len));
    const int expected_pdu_len = raw_frame_len - TC_FRAME_HEADER_SIZE - TC_SEGMENT_HDR_SIZE - FECF_SIZE;
    ASSERT_EQ(expected_pdu_len, processed_frame->tc_pdu_len);
    ASSERT_EQ(0, memcmp(processed_frame->tc_pdu, raw_frame + TC_FRAME_HEADER_SIZE + TC_SEGMENT_HDR_SIZE,
                        processed_frame->tc_pdu_len));

    /* A rejected replay must not leave the previously decrypted PDU visible. */
    ingest_len = secured_frame_len;
    ASSERT_EQ(CRYPTO_LIB_ERR_IV_OUTSIDE_WINDOW, Crypto_TC_ProcessSecurity(secured_frame, &ingest_len, processed_frame));
    ASSERT_EQ(0, processed_frame->tc_pdu_len);
    for (size_t i = 0; i < sizeof(processed_frame->tc_pdu); ++i)
        ASSERT_EQ(0, processed_frame->tc_pdu[i]);

    /* Disable only the FECF check so a corrupted tag reaches the backend. */
    crypto_config_tc.crypto_check_fecf = TC_CHECK_FECF_FALSE;
    memcpy(sa_ptr->iv, receiver_iv, sa_ptr->iv_len);
    secured_frame[secured_frame_len - FECF_SIZE - 1] ^= 1;
    ingest_len = secured_frame_len;
    ASSERT_NE(CRYPTO_LIB_SUCCESS, Crypto_TC_ProcessSecurity(secured_frame, &ingest_len, processed_frame));
    ASSERT_EQ(0, processed_frame->tc_pdu_len);
    for (size_t i = 0; i < sizeof(processed_frame->tc_pdu); ++i)
        ASSERT_EQ(0, processed_frame->tc_pdu[i]);
    secured_frame[secured_frame_len - FECF_SIZE - 1] ^= 1;

    /* Repeated post-AAD key failures exercise cleanup under LeakSanitizer. */
    crypto_key_t *key = key_if->get_key(sa_ptr->ekid);
    key->key_state    = KEY_PREACTIVE;
    for (int i = 0; i < 32; ++i)
    {
        ingest_len = secured_frame_len;
        ASSERT_NE(CRYPTO_LIB_SUCCESS, Crypto_TC_ProcessSecurity(secured_frame, &ingest_len, processed_frame));
    }
    key->key_state = KEY_ACTIVE;

    tc_gvcid_managed_parameters_array[0].max_frame_size = secured_frame_len - 1;
    ingest_len                                          = secured_frame_len;
    ASSERT_EQ(CRYPTO_LIB_ERR_TC_FRAME_SIZE_EXCEEDS_MANAGED_PARAM_MAX_LIMIT,
              Crypto_TC_ProcessSecurity(secured_frame, &ingest_len, processed_frame));
    tc_gvcid_managed_parameters_array[0].max_frame_size = secured_frame_len;
    ingest_len                                          = secured_frame_len;
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_TC_ProcessSecurity(secured_frame, &ingest_len, processed_frame));

    free(processed_frame);
    free(secured_frame);
    free(raw_frame);
    Crypto_Shutdown();
}

/**
 * @brief Exercise the ARSN window checking logic using AES CMAC
 * Test Cases: Replay, outside of window
 **/
UTEST(TC_PROCESS, EXERCISE_ARSN)
{
    remove("sa_save_file.bin");
    uint8_t *ptr_enc_frame = NULL;
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0); Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 1, TC_HAS_FECF,
    // TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024, AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 1;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface   sa_if = get_sa_interface_inmemory();
    crypto_key_t *akp   = NULL;
    status              = 0;

    // NIST supplied vectors
    // NOTE: Added Transfer Frame header to the plaintext
    char *buffer_nist_key_h = "ef9f9284cf599eac3b119905a7d18851e7e374cf63aea04358586b0f757670f8";
    char *buffer_arsn_h     = "0123"; // The last valid ARSN that was seen by the SA
    // For reference:        | Header  |SH SPI SN| Payload                       | MAC                           |FECF
    char *buffer_replay_h =
        "2003002B00FF000901231224DFEFB72A20D49E09256908874979fd56ca1ffc2697a700dbe6292c10e9ef1B49"; // ARSN is one less
                                                                                                    // than library
                                                                                                    // expects
    char *buffer_outside_window_h =
        "2003002B00FF000904441224DFEFB72A20D49E09256908874979fd56ca1ffc2697a700dbe6292c10e9ef9C5C"; // ARSN is outside
                                                                                                    // the positive
                                                                                                    // window
    char *buffer_good_arsn_h =
        "2003002B00FF000901241224DFEFB72A20D49E09256908874979fd56ca1ffc2697a700dbe6292c10e9ef8A3E"; // ARSN is the next
                                                                                                    // one expected
    char *buffer_good_arsn_with_gap_h =
        "2003002B00FF000901291224DFEFB72A20D49E09256908874979fd56ca1ffc2697a700dbe6292c10e9ef3EB4"; // ARSN is valid,
                                                                                                    // but not next one
                                                                                                    // expected
    uint8_t *buffer_replay_b, *buffer_outside_window_b, *buffer_good_arsn_b, *buffer_good_arsn_with_gap_b,
        *buffer_arsn_b, *buffer_nist_key_b = NULL;
    int buffer_replay_len, buffer_outside_window_len, buffer_good_arsn_len, buffer_good_arsn_with_gap_len,
        buffer_arsn_len, buffer_nist_key_len = 0;

    // Setup Processed Frame For Decryption
    TC_t *tc_nist_processed_frame;
    tc_nist_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;
    // Deactivate SA 1
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;
    // Activate SA 9
    sa_if->sa_get_from_spi(9, &test_association);
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->ecs_len        = 1;
    test_association->ecs            = CRYPTO_CIPHER_NONE;
    test_association->acs_len        = 1;
    test_association->acs            = CRYPTO_MAC_CMAC_AES256;
    test_association->est            = 0;
    test_association->ast            = 1;
    test_association->shivf_len      = 0;
    test_association->iv_len         = 0;
    test_association->shsnf_len      = 2;
    test_association->arsn_len       = 2;
    test_association->arsnw          = 5;
    test_association->abm_len        = 1024;
    test_association->akid           = 136;
    test_association->ekid           = 0;
    test_association->gvcid_blk.tfvn = 0;
    // memset(test_association->abm, 0x00, (test_association->abm_len * sizeof(uint8_t)));
    test_association->stmacf_len = 16;
    // Insert key into keyring of SA 9
    hex_conversion(buffer_nist_key_h, (char **)&buffer_nist_key_b, &buffer_nist_key_len);
    akp = key_if->get_key(test_association->akid);
    memcpy(akp->value, buffer_nist_key_b, buffer_nist_key_len);
    akp->key_state = KEY_ACTIVE;
    // Convert frames that will be processed
    hex_conversion(buffer_replay_h, (char **)&buffer_replay_b, &buffer_replay_len);
    hex_conversion(buffer_outside_window_h, (char **)&buffer_outside_window_b, &buffer_outside_window_len);
    hex_conversion(buffer_good_arsn_h, (char **)&buffer_good_arsn_b, &buffer_good_arsn_len);
    hex_conversion(buffer_good_arsn_with_gap_h, (char **)&buffer_good_arsn_with_gap_b, &buffer_good_arsn_with_gap_len);
    // Convert/Set input ARSN
    hex_conversion(buffer_arsn_h, (char **)&buffer_arsn_b, &buffer_arsn_len);
    memcpy(test_association->arsn, buffer_arsn_b, buffer_arsn_len);
    // Expect to fail on replay
    printf(KGRN "Checking replay - using previous received ARSN...\n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_replay_b, &buffer_replay_len, tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_ARSN_OUTSIDE_WINDOW, status);
    // Expect to fail on counter being too high
    printf(KGRN "Checking replay - using ARSN outside the window...\n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_outside_window_b, &buffer_outside_window_len, tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_ARSN_OUTSIDE_WINDOW, status);

    // Expect success on valid ARSN
    printf(KGRN "Checking next valid ARSN... should be able to receive it... \n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_good_arsn_b, &buffer_good_arsn_len, tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    // Expect success on valid ARSN within window, but has a gap
    printf(KGRN "Checking valid ARSN within window... should be able to receive it... \n" RESET);
    status =
        Crypto_TC_ProcessSecurity(buffer_good_arsn_with_gap_b, &buffer_good_arsn_with_gap_len, tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    // Validate that the SA ARSN is updated to the most recently received ARSN
    // ARSN length in this testing is 2 bytes
    printf(KGRN "Verifying ARSN updated correctly...\n" RESET);
    printf("SA ARSN is now:\t");
    for (int i = 0; i < test_association->shsnf_len; i++)
    {
        printf("%02X", *(test_association->arsn + i));
        ASSERT_EQ(*(test_association->arsn + i),
                  *(buffer_good_arsn_with_gap_b + 8 + i)); // 8 is ARSN offset into packet
    }
    printf("\n");
    Crypto_Shutdown();
    free(tc_nist_processed_frame);
    free(ptr_enc_frame);
    free(buffer_nist_key_b);
    free(buffer_replay_b);
    free(buffer_outside_window_b);
    free(buffer_good_arsn_b);
    free(buffer_good_arsn_with_gap_b);
    free(buffer_arsn_b);
}

UTEST(TC_PROCESS, HAPPY_PATH_PROCESS_STATIC_IV_ROLLOVER)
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
    SaInterface sa_if = get_sa_interface_inmemory();

    char *dec_test_fe_h =
        "2003002D00000004FFFFFFFFFFFE610B082EA91C8AA93F08EAA642EA3189128D87159B2354AA753248F050022FD9";
    char *dec_test_ff_h =
        "2003002D00000004FFFFFFFFFFFFCECBA30A6E0B54ACE0D5F92D1360084822CFA46240C0CD7D6830A6A7771ECFEC";
    char *dec_test_00_h =
        "2003002D0000000400000000000064DB31BBC4656F072A8E4A706F9508C440A003496E8A71FD47621297DDCC393C";

    uint8_t *dec_test_fe_b, *dec_test_ff_b, *dec_test_00_b     = NULL;
    int      dec_test_fe_len, dec_test_ff_len, dec_test_00_len = 0;

    hex_conversion(dec_test_fe_h, (char **)&dec_test_fe_b, &dec_test_fe_len);
    hex_conversion(dec_test_ff_h, (char **)&dec_test_ff_b, &dec_test_ff_len);
    hex_conversion(dec_test_00_h, (char **)&dec_test_00_b, &dec_test_00_len);

    SecurityAssociation_t *test_association;

    int32_t return_val = -1;

    TC_t tc_sdls_processed_frame;
    memset(&tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

    // Default SA
    // Expose SA 1 for testing
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->ecs_len = 1;
    test_association->ecs     = CRYPTO_CIPHER_NONE;

    // Deactive SA 1
    test_association->sa_state = SA_NONE;

    // Expose SA 4 for testing
    sa_if->sa_get_from_spi(4, &test_association);
    test_association->arsn_len       = 0;
    test_association->gvcid_blk.vcid = 0;
    test_association->shivf_len      = 6;
    test_association->iv_len         = 12;
    test_association->ekid           = 130;
    // IV = "000000000000FFFFFFFFFFFE"
    test_association->iv[0]    = 0x00;
    test_association->iv[1]    = 0x00;
    test_association->iv[2]    = 0x00;
    test_association->iv[3]    = 0x00;
    test_association->iv[4]    = 0x00;
    test_association->iv[5]    = 0x00;
    test_association->iv[6]    = 0xFF;
    test_association->iv[7]    = 0xFF;
    test_association->iv[8]    = 0xFF;
    test_association->iv[9]    = 0xFF;
    test_association->iv[10]   = 0xFF;
    test_association->iv[11]   = 0xFD;
    test_association->ast      = 1;
    test_association->est      = 1;
    test_association->sa_state = SA_OPERATIONAL;
    test_association->ecs      = CRYPTO_CIPHER_AES256_GCM;

    Crypto_saPrint(test_association);
    return_val = Crypto_TC_ProcessSecurity(dec_test_fe_b, &dec_test_fe_len, &tc_sdls_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
    ASSERT_EQ(test_association->iv[11], 0xFE);

    return_val = Crypto_TC_ProcessSecurity(dec_test_ff_b, &dec_test_ff_len, &tc_sdls_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
    ASSERT_EQ(test_association->iv[11], 0xFF);

    return_val = Crypto_TC_ProcessSecurity(dec_test_00_b, &dec_test_00_len, &tc_sdls_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
    for (int i = 0; i < test_association->iv_len; i++)
    {
        ASSERT_EQ(test_association->iv[i], 0x00);
    }
    Crypto_saPrint(test_association);

    Crypto_Shutdown();
    free(dec_test_fe_b);
    free(dec_test_ff_b);
    free(dec_test_00_b);
}

UTEST(TC_PROCESS, HAPPY_PATH_PROCESS_NONTRANSMITTED_INCREMENTING_IV_ROLLOVER)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0); Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 1, TC_HAS_FECF,
    // TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024, AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 1;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface sa_if = get_sa_interface_inmemory();

    char *dec_test_fe_h =
        "2003002D00000004FFFFFFFFFFFE610B082EA91C8AA93F08EAA642EA3189128D87159B2354AA753248F050022FD9";
    char *dec_test_ff_h =
        "2003002D00000004FFFFFFFFFFFFCECBA30A6E0B54ACE0D5F92D1360084822CFA46240C0CD7D6830A6A7771ECFEC";
    char *dec_test_00_h =
        "2003002D00000004000000000000CEB2378F0F335664496406AC4F3A2ABFFD8678CB76DD009D7FE5B425BB96F567";

    uint8_t *dec_test_fe_b, *dec_test_ff_b, *dec_test_00_b     = NULL;
    int      dec_test_fe_len, dec_test_ff_len, dec_test_00_len = 0;

    hex_conversion(dec_test_fe_h, (char **)&dec_test_fe_b, &dec_test_fe_len);
    hex_conversion(dec_test_ff_h, (char **)&dec_test_ff_b, &dec_test_ff_len);
    hex_conversion(dec_test_00_h, (char **)&dec_test_00_b, &dec_test_00_len);

    SecurityAssociation_t *test_association;

    int32_t return_val = -1;

    TC_t *tc_sdls_processed_frame;
    tc_sdls_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);
    memset(tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

    // Default SA
    // Expose SA 1 for testing
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->ecs_len = 1;
    test_association->ecs     = CRYPTO_CIPHER_NONE;

    // Deactive SA 1
    test_association->sa_state = SA_NONE;

    // Expose SA 4 for testing
    sa_if->sa_get_from_spi(4, &test_association);
    test_association->arsn_len       = 0;
    test_association->gvcid_blk.vcid = 0;
    test_association->shivf_len      = 6;
    test_association->iv_len         = 12;
    test_association->ekid           = 130;
    sa_if->sa_setIV(test_association->spi, "000000000000FFFFFFFFFFFD");
    test_association->ast      = 1;
    test_association->est      = 1;
    test_association->sa_state = SA_OPERATIONAL;
    test_association->ecs      = CRYPTO_CIPHER_AES256_GCM;

    Crypto_saPrint(test_association);
    return_val = Crypto_TC_ProcessSecurity(dec_test_fe_b, &dec_test_fe_len, tc_sdls_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
    ASSERT_EQ(test_association->iv[11], 0xFE);
    return_val = Crypto_TC_ProcessSecurity(dec_test_ff_b, &dec_test_ff_len, tc_sdls_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
    ASSERT_EQ(test_association->iv[11], 0xFF);
    // test_association->iv[5] = 0x01;
    return_val = Crypto_TC_ProcessSecurity(dec_test_00_b, &dec_test_00_len, tc_sdls_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
    ASSERT_EQ(test_association->iv[0], 0x00);
    ASSERT_EQ(test_association->iv[1], 0x00);
    ASSERT_EQ(test_association->iv[2], 0x00);
    ASSERT_EQ(test_association->iv[3], 0x00);
    ASSERT_EQ(test_association->iv[4], 0x00);
    ASSERT_EQ(test_association->iv[5], 0x01);
    ASSERT_EQ(test_association->iv[6], 0x00);
    ASSERT_EQ(test_association->iv[7], 0x00);
    ASSERT_EQ(test_association->iv[8], 0x00);
    ASSERT_EQ(test_association->iv[9], 0x00);
    ASSERT_EQ(test_association->iv[10], 0x00);
    ASSERT_EQ(test_association->iv[11], 0x00);

    Crypto_saPrint(test_association);

    Crypto_Shutdown();

    free(dec_test_fe_b);
    free(dec_test_ff_b);
    free(dec_test_00_b);
    free(tc_sdls_processed_frame);
}

UTEST(TC_PROCESS, HAPPY_PATH_PROCESS_NONTRANSMITTED_INCREMENTING_ARSN_ROLLOVER)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_FALSE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0); Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 1, TC_HAS_FECF,
    // TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024, AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 1;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    SaInterface sa_if = get_sa_interface_inmemory();

    char *dec_test_fe_h = "2003002900000004FFFE80D2C70008197F0B00310000B1FE7F97816F523951BAF0445DB078B502760741";
    char *dec_test_ff_h = "2003002900000004FFFF80D2C70008197F0B00310000B1FE7F97816F523951BAF0445DB078B502768968";
    char *dec_test_00_h = "2003002900000004000080D2C70008197F0B00310000B1FE7F97816F523951BAF0445DB078B50276E797";

    uint8_t *dec_test_fe_b, *dec_test_ff_b, *dec_test_00_b     = NULL;
    int      dec_test_fe_len, dec_test_ff_len, dec_test_00_len = 0;

    hex_conversion(dec_test_fe_h, (char **)&dec_test_fe_b, &dec_test_fe_len);
    hex_conversion(dec_test_ff_h, (char **)&dec_test_ff_b, &dec_test_ff_len);
    hex_conversion(dec_test_00_h, (char **)&dec_test_00_b, &dec_test_00_len);

    SecurityAssociation_t *test_association;

    int32_t return_val = -1;

    TC_t tc_sdls_processed_frame;
    memset(&tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

    // Default SA
    // Expose SA 1 for testing
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->ecs_len = 1;
    test_association->ecs     = CRYPTO_CIPHER_NONE;

    // Deactive SA 1
    test_association->sa_state = SA_NONE;

    // Expose SA 4 for testing
    sa_if->sa_get_from_spi(4, &test_association);
    test_association->sa_state  = SA_OPERATIONAL;
    test_association->shivf_len = 0;
    test_association->iv_len    = 0;
    test_association->est       = 0;
    test_association->ast       = 1;
    test_association->ecs_len   = 1;
    test_association->ecs       = CRYPTO_CIPHER_NONE;
    test_association->acs_len   = 1;
    test_association->acs       = CRYPTO_MAC_CMAC_AES256;
    test_association->arsn_len  = 3;
    test_association->shsnf_len = 2;
    // ARSN = "05FFFD"
    test_association->arsn[0] = 0x05;
    test_association->arsn[1] = 0xFF;
    test_association->arsn[2] = 0xFD;

    // This TA was originally setup for AESGCM, need to specify an akid so we can use it for a MAC
    test_association->akid = 130;

    Crypto_saPrint(test_association);
    return_val = Crypto_TC_ProcessSecurity(dec_test_fe_b, &dec_test_fe_len, &tc_sdls_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
    ASSERT_EQ(test_association->arsn[2], 0xFE);

    return_val = Crypto_TC_ProcessSecurity(dec_test_ff_b, &dec_test_ff_len, &tc_sdls_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
    ASSERT_EQ(test_association->arsn[2], 0xFF);

    // test_association->iv[5] = 0x01;
    return_val = Crypto_TC_ProcessSecurity(dec_test_00_b, &dec_test_00_len, &tc_sdls_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, return_val);
    ASSERT_EQ(test_association->arsn[0], 0x06);
    ASSERT_EQ(test_association->arsn[1], 0x00);
    ASSERT_EQ(test_association->arsn[2], 0x00);

    Crypto_saPrint(test_association);

    Crypto_Shutdown();

    free(dec_test_fe_b);
    free(dec_test_ff_b);
    free(dec_test_00_b);
}

UTEST(TC_PROCESS, ERROR_TC_INPUT_FRAME_TOO_SHORT_FOR_SPEC)
{
    remove("sa_save_file.bin");
    int32_t status = CRYPTO_LIB_SUCCESS;
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 4,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    TC_t *tc_sdls_processed_frame;
    tc_sdls_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);
    memset(tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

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
    status = Crypto_TC_ProcessSecurity(test_frame_pt_b, &test_frame_pt_len, tc_sdls_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_INPUT_FRAME_TOO_SHORT_FOR_TC_STANDARD, status);

    Crypto_Shutdown();
    free(tc_sdls_processed_frame);
    free(test_frame_pt_b);
}

UTEST(TC_PROCESS, ERROR_TC_INPUT_FRAME_TOO_SHORT_FOR_SPECIFIED_FRAME_LENGTH_HEADER)
{
    int32_t status = CRYPTO_LIB_SUCCESS;
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 4,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    TC_t *tc_sdls_processed_frame;
    tc_sdls_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);
    memset(tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

    char    *test_frame_pt_h   = "200304260000020000000000000000000000309e09deeaa375487983a89f3ed7519a230baf22"; //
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
    status = Crypto_TC_ProcessSecurity(test_frame_pt_b, &test_frame_pt_len, tc_sdls_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_TC_FRAME_LENGTH_MISMATCH, status);

    Crypto_Shutdown();
    free(test_frame_pt_b);
    free(tc_sdls_processed_frame);
}

UTEST(TC_PROCESS, HAPPY_PATH_DECRYPT_CBC)
{
    remove("sa_save_file.bin");
    int32_t status = CRYPTO_LIB_SUCCESS;
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    TC_t *tc_sdls_processed_frame;
    tc_sdls_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);
    memset(tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

    char    *test_frame_pt_h = "2003002A0000000B00000000000000000000000000000000025364F9BC3344AF359DA06CA886746F59A0AB";
    uint8_t *test_frame_pt_b = NULL;
    int      test_frame_pt_len = 0;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;
    sa_if->sa_get_from_spi(11, &test_association);
    test_association->arsn_len       = 0;
    test_association->shsnf_len      = 0;
    test_association->ast            = 0;
    test_association->stmacf_len     = 0;
    test_association->ekid           = 130;
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->gvcid_blk.tfvn = 0;

    crypto_key_t *ekp = NULL;
    ekp               = key_if->get_key(test_association->ekid);
    ekp->key_state    = KEY_ACTIVE;

    crypto_key_t *akp = NULL;
    akp               = key_if->get_key(test_association->akid);
    akp->key_state    = KEY_ACTIVE;

    // Convert input test frame
    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);

    status = Crypto_TC_ProcessSecurity(test_frame_pt_b, &test_frame_pt_len, tc_sdls_processed_frame);

    char    *truth_data_h = "80d2c70008197f0b00310000b1fe";
    uint8_t *truth_data_b = NULL;
    int      truth_data_l = 0;

    hex_conversion(truth_data_h, (char **)&truth_data_b, &truth_data_l);
    // printf("Decrypted Frame:\n");
    for (int i = 0; i < tc_sdls_processed_frame->tc_pdu_len; i++)
    {
        // printf("%02x -> %02x ", tc_sdls_processed_frame->tc_pdu[i], truth_data_b[i]);
        ASSERT_EQ(tc_sdls_processed_frame->tc_pdu[i], truth_data_b[i]);
    }
    // printf("\n");

    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    free(tc_sdls_processed_frame);
    free(test_frame_pt_b);
    free(truth_data_b);
    Crypto_Shutdown();
}

/**
 * @brief Unit Test: Decryption CBC with 1 Byte of padding
 **/
UTEST(TC_PROCESS, DECRYPT_CBC_1B)
{
    remove("sa_save_file.bin");
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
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
    int32_t status = Crypto_Init();

    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    TC_t *tc_sdls_processed_frame;
    tc_sdls_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);
    memset(tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

    char    *test_frame_pt_h = "2003002A0000000B00000000000000000000000000000000011C1741A95DE7EF6FCF2B20B6F09E9FD29988";
    uint8_t *test_frame_pt_b = NULL;
    int      test_frame_pt_len = 0;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;
    sa_if->sa_get_from_spi(11, &test_association);
    test_association->arsn_len       = 0;
    test_association->shsnf_len      = 0;
    test_association->ast            = 0;
    test_association->stmacf_len     = 0;
    test_association->ekid           = 130;
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->gvcid_blk.tfvn = 0;

    crypto_key_t *ekp = NULL;
    ekp               = key_if->get_key(test_association->ekid);
    ekp->key_state    = KEY_ACTIVE;

    crypto_key_t *akp = NULL;
    akp               = key_if->get_key(test_association->akid);
    akp->key_state    = KEY_ACTIVE;

    // Convert input test frame
    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);

    status = Crypto_TC_ProcessSecurity(test_frame_pt_b, &test_frame_pt_len, tc_sdls_processed_frame);

    char    *truth_data_h = "80d2c70008197f0b0031000000b1fe";
    uint8_t *truth_data_b = NULL;
    int      truth_data_l = 0;

    hex_conversion(truth_data_h, (char **)&truth_data_b, &truth_data_l);
    // printf("Decrypted Frame:\n");
    for (int i = 0; i < tc_sdls_processed_frame->tc_pdu_len; i++)
    {
        printf("%02x -> %02x ", tc_sdls_processed_frame->tc_pdu[i], truth_data_b[i]);
        ASSERT_EQ(tc_sdls_processed_frame->tc_pdu[i], truth_data_b[i]);
    }
    // printf("\n");

    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    free(test_frame_pt_b);
    free(tc_sdls_processed_frame);
    free(truth_data_b);
    Crypto_Shutdown();
}

/**
 * @brief Unit Test: Decryption CBC with 16 Bytes of padding
 **/
UTEST(TC_PROCESS, DECRYPT_CBC_16B)
{
    remove("sa_save_file.bin");
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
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
    int32_t status = Crypto_Init();

    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    TC_t *tc_sdls_processed_frame;
    tc_sdls_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);
    memset(tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

    char *test_frame_pt_h = "2003003A0000000B00000000000000000000000000000000103970EAE4C05ACD1B0C348FDA174DF73EF0E2D603"
                            "996C4B78B992CD60918729D3A47A";
    uint8_t *test_frame_pt_b   = NULL;
    int      test_frame_pt_len = 0;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;
    sa_if->sa_get_from_spi(11, &test_association);
    test_association->arsn_len       = 0;
    test_association->shsnf_len      = 0;
    test_association->ast            = 0;
    test_association->stmacf_len     = 0;
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->ekid           = 130;
    test_association->gvcid_blk.tfvn = 0;

    crypto_key_t *ekp = NULL;
    ekp               = key_if->get_key(test_association->ekid);
    ekp->key_state    = KEY_ACTIVE;

    crypto_key_t *akp = NULL;
    akp               = key_if->get_key(test_association->akid);
    akp->key_state    = KEY_ACTIVE;

    // Convert input test frame
    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);

    status = Crypto_TC_ProcessSecurity(test_frame_pt_b, &test_frame_pt_len, tc_sdls_processed_frame);

    char    *truth_data_h = "80d2c70008197f0b003100000000b1fe";
    uint8_t *truth_data_b = NULL;
    int      truth_data_l = 0;

    hex_conversion(truth_data_h, (char **)&truth_data_b, &truth_data_l);
    // printf("Decrypted Frame:\n");
    for (int i = 0; i < tc_sdls_processed_frame->tc_pdu_len; i++)
    {
        printf("%02x -> %02x ", tc_sdls_processed_frame->tc_pdu[i], truth_data_b[i]);
        ASSERT_EQ(tc_sdls_processed_frame->tc_pdu[i], truth_data_b[i]);
    }
    // printf("\n");

    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    free(test_frame_pt_b);
    free(tc_sdls_processed_frame);
    free(truth_data_b);
    Crypto_Shutdown();
}

/**
 * @brief GCM window checking should be able to check IV and ARSN counters
 * Test Cases: Replay, outside of window
 **/
// TODO: Removed due to ARSN only being allowed with Auth/Auth Enc. Must rework!
UTEST(TC_PROCESS, GCM_IV_AND_ARSN)
{
    remove("sa_save_file.bin");
    uint8_t *ptr_enc_frame = NULL;
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0); Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 1, TC_NO_FECF,
    // TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024, AOS_NO_FHEC, AOS_NO_IZ, 0);

    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 1;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 2;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 3;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    Crypto_Init();
    SaInterface   sa_if  = get_sa_interface_inmemory();
    crypto_key_t *ekp    = NULL;
    int           status = 0;

    // NIST supplied vectors
    // NOTE: Added Transfer Frame header to the plaintext
    char *buffer_arsn_h     = "0123"; // The last valid ARSN that was seen by the SA
    char *buffer_nist_key_h = "ef9f9284cf599eac3b119905a7d18851e7e374cf63aea04358586b0f757670f8";
    char *buffer_nist_iv_h  = "b6ac8e4963f49207ffd6374b"; // The last valid IV that was seen by the SA
    char *buffer_replay_h = "2003003500FF0009B6AC8E4963F49207FFD6374B1224DFEFB72A20D49E09256908874979DFC1711E5265126421"
                            "be41438096b6415a4b"; // IV is one less than library
                                                  // expects
    char *buffer_outside_window_h = "2003003500FF0009B6AC8E4963F49207FFD6375C1224DFEFB72A20D49E09256908874979B36E000000"
                                    "00000000000000000000000000"; // IV is outside the positive
                                                                  // window
    char *buffer_bad_iv_bad_arsn_h = "2003003500FF0009B6AC8E4963F49207FFD6374C01231224DFEFB72A20D49E0925690887497951E39"
                                     "3DBFEB6FBBC2FF8486D8050B099"; // IV isa replay, ARSN is a
                                                                    // replay
    char *buffer_good_iv_bad_arsn_h = "2003003500FF0009B6AC8E4963F49207FFD6374C01231224DFEFB72A20D49E0925690887497951E3"
                                      "93DBFEB6FBBC2FF8486D8050B099"; // IV is the next one expected,
                                                                      // ARSN is a replay
    char *buffer_bad_iv_good_arsn_h = "2003003500FF0009B6AC8E4963F49207FFD6374B01241224DFEFB72A20D49E09256908874979ED73"
                                      "F3B3363E24D6A3400BAFA8AE3F86"; // IV is a replay, ARSN is next
                                                                      // expected
    char *buffer_good_iv_with_gap_h = "2003003500FF0009B6AC8E4963F49207FFD6374F1224DFEFB72A20D49E092569088749799C490000"
                                      "0000000000000000000000000000"; // IV is valid, but not next one
                                                                      // expected
    char *buffer_high_iv_good_arsn_h = "2003003500FF0009B6AC8E4963F49207FFD6374B01241224DFEFB72A20D49E09256908874979ED7"
                                       "3F3B3363E24D6A3400BAFA8AE3F86"; // IV is outside upper bounds,
                                                                        // ARSN is next expected
    char *buffer_good_iv_high_arsn_h = "2003003500FF0009B6AC8E4963F49207FFD6374BFFFE1224DFEFB72A20D49E09256908874979ED7"
                                       "3F3B3363E24D6A3400BAFA8AE3F86"; // IV is next expected, ARSN is
                                                                        // outside upper bounds
    char *buffer_good_iv_good_arsn_h = "2003003500FF0009B6AC8E4963F49207FFD6374C01241224DFEFB72A20D49E0925690887497951E"
                                       "393DBFEB6FBBC2FF8486D8050B099"; // IV is next expected, ARSN is
                                                                        // next expected
    char *buffer_good_iv_gap_good_arsn_gap_h = "2003003500FF0009B6AC8E4963F49207FFD6375101291224DFEFB72A20D49E092569088"
                                               "74979E825D7A95C2A3106D97FA136847968EA"; // IV is next expected, ARSN is
                                                                                        // next expected

    uint8_t *buffer_replay_b, *buffer_outside_window_b, *buffer_bad_iv_bad_arsn_b, *buffer_good_iv_bad_arsn_b,
        *buffer_bad_iv_good_arsn_b, *buffer_good_iv_with_gap_b, *buffer_high_iv_good_arsn_b,
        *buffer_good_iv_high_arsn_b, *buffer_nist_iv_b, *buffer_nist_key_b, *buffer_good_iv_good_arsn_b,
        *buffer_good_iv_gap_good_arsn_gap_b, *buffer_arsn_b = NULL;
    int buffer_replay_len, buffer_outside_window_len, buffer_bad_iv_bad_arsn_len, buffer_good_iv_bad_arsn_len,
        buffer_bad_iv_good_arsn_len, buffer_good_iv_with_gap_len, buffer_high_iv_good_arsn_len,
        buffer_good_iv_high_arsn_len, buffer_nist_iv_len, buffer_nist_key_len, buffer_good_iv_good_arsn_len,
        buffer_good_iv_gap_good_arsn_gap_len, buffer_arsn_len = 0;

    // Setup Processed Frame For Decryption
    TC_t *tc_nist_processed_frame;
    tc_nist_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;
    // Deactivate SA 1
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;
    // Activate SA 9
    sa_if->sa_get_from_spi(9, &test_association);
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->ecs_len        = 1;
    test_association->ecs            = CRYPTO_CIPHER_AES256_GCM;
    test_association->acs            = CRYPTO_MAC_HMAC_SHA256;
    test_association->shsnf_len      = 2;
    test_association->arsn_len       = 2;
    test_association->arsnw          = 5;
    test_association->est            = 1;
    test_association->ast            = 1;
    test_association->ekid           = 136;
    test_association->akid           = 0;
    test_association->shivf_len      = 12;
    test_association->iv_len         = 12;
    test_association->shplf_len      = 0;
    test_association->arsnw_len      = 1;
    test_association->stmacf_len     = 0;
    test_association->abm_len        = 1024;
    test_association->stmacf_len     = 16;
    test_association->gvcid_blk.tfvn = 0;

    // Insert key into keyring of SA 9
    hex_conversion(buffer_nist_key_h, (char **)&buffer_nist_key_b, &buffer_nist_key_len);
    ekp = key_if->get_key(test_association->ekid);
    memcpy(ekp->value, buffer_nist_key_b, buffer_nist_key_len);

    ekp->key_state = KEY_ACTIVE;

    // Convert frames that will be processed
    hex_conversion(buffer_replay_h, (char **)&buffer_replay_b, &buffer_replay_len);
    hex_conversion(buffer_outside_window_h, (char **)&buffer_outside_window_b, &buffer_outside_window_len);
    hex_conversion(buffer_bad_iv_bad_arsn_h, (char **)&buffer_bad_iv_bad_arsn_b, &buffer_bad_iv_bad_arsn_len);
    hex_conversion(buffer_good_iv_bad_arsn_h, (char **)&buffer_good_iv_bad_arsn_b, &buffer_good_iv_bad_arsn_len);
    hex_conversion(buffer_bad_iv_good_arsn_h, (char **)&buffer_bad_iv_good_arsn_b, &buffer_bad_iv_good_arsn_len);
    hex_conversion(buffer_good_iv_with_gap_h, (char **)&buffer_good_iv_with_gap_b, &buffer_good_iv_with_gap_len);
    hex_conversion(buffer_high_iv_good_arsn_h, (char **)&buffer_high_iv_good_arsn_b, &buffer_high_iv_good_arsn_len);
    hex_conversion(buffer_good_iv_high_arsn_h, (char **)&buffer_good_iv_high_arsn_b, &buffer_good_iv_high_arsn_len);
    hex_conversion(buffer_good_iv_good_arsn_h, (char **)&buffer_good_iv_good_arsn_b, &buffer_good_iv_good_arsn_len);
    hex_conversion(buffer_good_iv_gap_good_arsn_gap_h, (char **)&buffer_good_iv_gap_good_arsn_gap_b,
                   &buffer_good_iv_gap_good_arsn_gap_len);
    // Convert/Set input IV
    hex_conversion(buffer_nist_iv_h, (char **)&buffer_nist_iv_b, &buffer_nist_iv_len);
    memcpy(test_association->iv, buffer_nist_iv_b, buffer_nist_iv_len);
    // Convert/Set input ARSN
    hex_conversion(buffer_arsn_h, (char **)&buffer_arsn_b, &buffer_arsn_len);
    memcpy(test_association->arsn, buffer_arsn_b, buffer_arsn_len);

    // Expect to fail on ARSN (Bad IV, bad ARSN)
    printf(KGRN "Checking replay - using previous received ARSN and previous IV...\n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_bad_iv_bad_arsn_b, &buffer_bad_iv_bad_arsn_len, tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_ARSN_OUTSIDE_WINDOW, status);

    // Expect to fail on ARSN (Good IV, bad ARSN)
    printf(KGRN "Checking replay - using previous received ARSN...\n" RESET);
    status =
        Crypto_TC_ProcessSecurity(buffer_good_iv_bad_arsn_b, &buffer_good_iv_bad_arsn_len, tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_ARSN_OUTSIDE_WINDOW, status);
    // Verify IV did not increment since ARSN was bad
    for (int i = 0; i < test_association->iv_len; i++)
    {
        ASSERT_EQ(test_association->iv[i], buffer_nist_iv_b[i]);
    }

    // Expect to fail on IV (Bad IV, Good ARSN)
    printf(KGRN "Checking replay - using previous received IV...\n" RESET);
    status =
        Crypto_TC_ProcessSecurity(buffer_bad_iv_good_arsn_b, &buffer_bad_iv_good_arsn_len, tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_IV_OUTSIDE_WINDOW, status);
    // Verify ARSN did not increment since IV was bad
    for (int i = 0; i < test_association->arsn_len; i++)
    {
        ASSERT_EQ(test_association->arsn[i], buffer_arsn_b[i]);
    }

    // Expect to fail on IV counter being too high
    // Check w/ Mike
    printf(KGRN "Checking replay - using IV outside (above) the window...\n" RESET);
    status =
        Crypto_TC_ProcessSecurity(buffer_high_iv_good_arsn_b, &buffer_high_iv_good_arsn_len, tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_IV_OUTSIDE_WINDOW, status);

    // Expect to fail on ARSN counter being too high
    // Check w/ Mike
    printf(KGRN "Checking replay - using ARSN outside (above) the window...\n" RESET);
    status =
        Crypto_TC_ProcessSecurity(buffer_good_iv_high_arsn_b, &buffer_good_iv_high_arsn_len, tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_ARSN_OUTSIDE_WINDOW, status);

    // Expect success on next valid IV && ARSN
    printf(KGRN "Checking  next valid IV && valid ARSN... should be able to receive it... \n" RESET);
    status =
        Crypto_TC_ProcessSecurity(buffer_good_iv_good_arsn_b, &buffer_good_iv_good_arsn_len, tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    // Verify IV LSB incremented
    ASSERT_EQ(test_association->iv[test_association->iv_len - 1], 0x4C);
    // Verify ARSN LSB incremented
    ASSERT_EQ(test_association->arsn[test_association->arsn_len - 1], 0x24);

    // Expect success on valid IV and ARSNs within window, but have a gap
    printf(KGRN "Checking valid IV and ARSN within window... should be able to receive it... \n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_good_iv_gap_good_arsn_gap_b, &buffer_good_iv_gap_good_arsn_gap_len,
                                       tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    // Validate that the SA IV is updated to the most recently received IV
    // IV length in this testing is 12 bytes
    printf(KGRN "Verifying IV updated correctly...\n" RESET);
    printf("SA IV is now:\t");
    for (int i = 0; i < test_association->shivf_len; i++)
    {
        ASSERT_EQ(*(test_association->iv + i),
                  *(buffer_good_iv_gap_good_arsn_gap_b + 8 + i)); // 8 is IV offset into packet
        printf("%02X", *(test_association->iv + i));
    }
    printf("\n");
    // Validate that the SA ARSN is updated to the most recently received IV
    // ARSN length in this testing is 2 bytes
    printf(KGRN "Verifying ARSN updated correctly...\n" RESET);
    printf("SA ARSN is now:\t");
    for (int i = 0; i < test_association->arsn_len; i++)
    {
        ASSERT_EQ(*(test_association->arsn + i),
                  *(buffer_good_iv_gap_good_arsn_gap_b + 8 + test_association->shivf_len +
                    i)); // 8 + shivf is IV offset into packet
        printf("%02X", *(test_association->arsn + i));
    }
    printf("\n");
    Crypto_Shutdown();
    free(buffer_replay_b);
    free(buffer_outside_window_b);
    free(buffer_bad_iv_bad_arsn_b);
    free(buffer_good_iv_bad_arsn_b);
    free(buffer_bad_iv_good_arsn_b);
    free(buffer_good_iv_with_gap_b);
    free(buffer_high_iv_good_arsn_b);
    free(buffer_good_iv_high_arsn_b);
    free(buffer_good_iv_good_arsn_b);
    free(buffer_good_iv_gap_good_arsn_gap_b);
    free(buffer_arsn_b);
    free(ptr_enc_frame);
    free(buffer_nist_iv_b);
    free(buffer_nist_key_b);
    free(tc_nist_processed_frame);
}

UTEST(TC_PROCESS, TC_SA_SEGFAULT_TEST)
{
    remove("sa_save_file.bin");
    // Local Variables
    int32_t status = CRYPTO_LIB_SUCCESS;

    // Configure Parameters
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // AOS Tests
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t AOS_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(AOS_Managed_Parameters);
    status = Crypto_Init();

    TC_t *tc_sdls_processed_frame;
    tc_sdls_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);
    memset(tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

    // Test frame setup
    char    *test_frame_pt_h = "2003002A000000FF00000000000000000000000000000000025364F9BC3344AF359DA06CA886748F59A0AB";
    uint8_t *test_frame_pt_b = NULL;
    int      test_frame_pt_len = 0;

    // Convert input test frame
    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);

    status = Crypto_TC_ProcessSecurity(test_frame_pt_b, &test_frame_pt_len, tc_sdls_processed_frame);

    ASSERT_EQ(CRYPTO_LIB_ERR_SPI_INDEX_OOB, status);
    free(test_frame_pt_b);
    free(tc_sdls_processed_frame);
    Crypto_Shutdown();
}

UTEST(TC_PROCESS, TC_SA_NOT_OPERATIONAL)
{
    remove("sa_save_file.bin");
    // Local Variables
    int32_t status = CRYPTO_LIB_SUCCESS;

    // Configure Parameters
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // AOS Tests
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t AOS_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_NO_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(AOS_Managed_Parameters);

    status = Crypto_Init();

    TC_t *tc_sdls_processed_frame;
    tc_sdls_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);
    memset(tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

    // Test frame setup
    char    *test_frame_pt_h   = "2003000C00002C414243444546";
    uint8_t *test_frame_pt_b   = NULL;
    int      test_frame_pt_len = 0;

    // Convert input test frame
    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);

    status = Crypto_TC_ProcessSecurity(test_frame_pt_b, &test_frame_pt_len, tc_sdls_processed_frame);

    ASSERT_EQ(CRYPTO_LIB_ERR_SA_NOT_OPERATIONAL, status);
    free(test_frame_pt_b);
    free(tc_sdls_processed_frame);
    Crypto_Shutdown();
}

UTEST(TC_PROCESS, TC_KEY_STATE_TEST)
{
    remove("sa_save_file.bin");
    // Local Variables
    int32_t status = CRYPTO_LIB_SUCCESS;

    // Configure Parameters
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // AOS Tests
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t AOS_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(AOS_Managed_Parameters);

    status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    TC_t *tc_sdls_processed_frame;
    tc_sdls_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);
    memset(tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

    // Test frame setup
    char    *test_frame_pt_h = "2003002A0000000100000000000000000000000000000000025364F9BC3344AF359DA06CA886748F5939DE";
    uint8_t *test_frame_pt_b = NULL;
    int      test_frame_pt_len = 0;

    SecurityAssociation_t *test_association;
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state  = SA_OPERATIONAL;
    test_association->est       = 1;
    test_association->arsn_len  = 0;
    test_association->shsnf_len = 0;

    crypto_key_t *ekp = NULL;
    ekp               = key_if->get_key(test_association->ekid);
    ekp->key_state    = KEY_DEACTIVATED;

    crypto_key_t *akp = NULL;
    akp               = key_if->get_key(test_association->akid);
    akp->key_state    = KEY_DEACTIVATED;

    // Convert input test frame
    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);

    status = Crypto_TC_ProcessSecurity(test_frame_pt_b, &test_frame_pt_len, tc_sdls_processed_frame);

    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_STATE_INVALID, status);
    free(test_frame_pt_b);
    free(tc_sdls_processed_frame);
    Crypto_Shutdown();
}

UTEST(TC_PROCESS, TC_MISSING_KEY_IDS)
{
    remove("sa_save_file.bin");
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_FALSE, TC_NO_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_FALSE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    TCGvcidManagedParameters_t managed_parameters = {0, 0x0003, 0, TC_NO_FECF, TC_NO_SEGMENT_HDRS, 1024, 1};
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_Add_TC_Gvcid_Managed_Parameters(managed_parameters));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Init());

    SecurityAssociation_t sa  = {0};
    crypto_key_t         *ekp = NULL;
    crypto_key_t         *akp = NULL;

    sa.est  = 1;
    sa.ekid = NUM_KEYS;
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_ID_ERROR, Crypto_TC_Get_Keys(&ekp, &akp, &sa));

    sa.est  = 0;
    sa.ast  = 1;
    sa.akid = NUM_KEYS;
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_ID_ERROR, Crypto_TC_Get_Keys(&ekp, &akp, &sa));
    Crypto_Shutdown();
}

UTEST(TC_PROCESS, TC_HEAP_BUFFER_OVERFLOW_TEST)
{
    remove("sa_save_file.bin");
    // Local Variables
    int32_t status = CRYPTO_LIB_SUCCESS;

    // Configure Parameters
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // AOS Tests
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t AOS_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(AOS_Managed_Parameters);

    status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    TC_t *tc_sdls_processed_frame;
    tc_sdls_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);
    memset(tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

    // Test frame setup
    char    *test_frame_pt_h   = "080300007f0b000afd020202027fff02020202020202020202020202029bdd5f3c98dd1c50d27a430"
                                 "a4b6757aa33ec183952a9f76e504eb5f8001066ed6c00c8788e11997f2a058da1633e11fed9851d45"
                                 "7bb31a9637ec8f4f15bc8575a0e7104dba5c666b17f7cccdc2adbff9";
    uint8_t *test_frame_pt_b   = NULL;
    int      test_frame_pt_len = 0;

    SecurityAssociation_t *test_association;
    sa_if->sa_get_from_spi(10, &test_association);
    test_association->sa_state  = SA_OPERATIONAL;
    test_association->est       = 1;
    test_association->arsn_len  = 0;
    test_association->shsnf_len = 0;

    crypto_key_t *ekp = NULL;
    ekp               = key_if->get_key(test_association->ekid);
    ekp->key_state    = KEY_ACTIVE;

    // Convert input test frame
    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);

    status = Crypto_TC_ProcessSecurity(test_frame_pt_b, &test_frame_pt_len, tc_sdls_processed_frame);

    ASSERT_EQ(CRYPTO_LIB_ERR_TC_FRAME_LENGTH_MISMATCH, status);
    free(test_frame_pt_b);
    free(tc_sdls_processed_frame);
    Crypto_Shutdown();
}

UTEST(TC_PROCESS, TC_PROCESS_PREP_AAD_UNDERFLOW_TEST)
{
    remove("sa_save_file.bin");
    // Local Variables
    int32_t status = CRYPTO_LIB_SUCCESS;

    // Configure Parameters
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // AOS Tests
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t AOS_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(AOS_Managed_Parameters);

    status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    TC_t *tc_sdls_processed_frame;
    tc_sdls_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);
    memset(tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

    // Test frame setup
    char    *test_frame_pt_h   = "080300080B00000AE3B20E";
    uint8_t *test_frame_pt_b   = NULL;
    int      test_frame_pt_len = 0;

    SecurityAssociation_t *test_association;
    sa_if->sa_get_from_spi(10, &test_association);
    test_association->sa_state = SA_OPERATIONAL;

    crypto_key_t *ekp = NULL;
    ekp               = key_if->get_key(test_association->ekid);
    ekp->key_state    = KEY_ACTIVE;

    // Convert input test frame
    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);

    status = Crypto_TC_ProcessSecurity(test_frame_pt_b, &test_frame_pt_len, tc_sdls_processed_frame);

    ASSERT_EQ(CRYPTO_LIB_ERR_TC_FRAME_LENGTH_MISMATCH, status);
    free(test_frame_pt_b);
    free(tc_sdls_processed_frame);
    Crypto_Shutdown();
}

UTEST(TC_PROCESS, TC_HEAP_BUFFER_OVERFLOW_TEST_2)
{
    remove("sa_save_file.bin");
    int status = CRYPTO_LIB_SUCCESS;
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_NO_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    TC_t *tc_sdls_processed_frame;
    tc_sdls_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);
    memset(tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

    // Test string
    char    *test_frame_pt_h   = "20030006190031FA2A79206F7F0DAD55CE54899DD37FA6D007B4E86DB4E86DA4B4E867";
    uint8_t *test_frame_pt_b   = NULL;
    int      test_frame_pt_len = 0;

    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);

    status = Crypto_TC_ProcessSecurity(test_frame_pt_b, &test_frame_pt_len, tc_sdls_processed_frame);

    Crypto_Shutdown();
    free(tc_sdls_processed_frame);
    free(test_frame_pt_b);
    ASSERT_EQ(CRYPTO_LIB_ERR_TC_FRAME_LENGTH_MISMATCH, status);
}

UTEST(TC_PROCESS, TC_PROCESS_IGNORE_SA_STATE)
{
    // first dont ignore state
    remove("sa_save_file.bin");
    int status = CRYPTO_LIB_SUCCESS;
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_FALSE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_NO_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    SecurityAssociation_t *sa_ptr;
    sa_if->sa_get_from_spi(4, &sa_ptr);
    sa_ptr->sa_state = SA_NONE;
    sa_ptr->abm_len  = 1024;

    TC_t *tc_sdls_processed_frame;
    tc_sdls_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);
    memset(tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

    // Test string
    char    *test_frame_pt_h   = "2003002719C00004000000000000000000000001ABBA571508526C3B9ED27B938C1B7B5F2343FECF";
    uint8_t *test_frame_pt_b   = NULL;
    int      test_frame_pt_len = 0;

    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);

    status = Crypto_TC_ProcessSecurity(test_frame_pt_b, &test_frame_pt_len, tc_sdls_processed_frame);

    Crypto_Shutdown();
    free(tc_sdls_processed_frame);
    free(test_frame_pt_b);
    ASSERT_EQ(CRYPTO_LIB_ERR_SA_NOT_OPERATIONAL, status);

    // now, ignore state
    remove("sa_save_file.bin");
    status = CRYPTO_LIB_SUCCESS;
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_TRUE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_FALSE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_NO_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters_2 = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters_2);
    status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    sa_if->sa_get_from_spi(4, &sa_ptr);
    sa_ptr->sa_state = SA_NONE;
    sa_ptr->abm_len  = 1024;

    tc_sdls_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);
    memset(tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

    // Test string
    test_frame_pt_h   = "2003002719C00004000000000000000000000001ABBA571508526C3B9ED27B938C1B7B5F2343FECF";
    test_frame_pt_b   = NULL;
    test_frame_pt_len = 0;

    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);

    status = Crypto_TC_ProcessSecurity(test_frame_pt_b, &test_frame_pt_len, tc_sdls_processed_frame);

    Crypto_Shutdown();
    free(tc_sdls_processed_frame);
    free(test_frame_pt_b);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
}

// 202c5026000014000000000000000000000013509e78a6ab914dff4d120ea4185622993f210857

UTEST(TC_PROCESS, TC_PROCESS_CHECK_FECF)
{
    // first dont ignore state
    remove("sa_save_file.bin");
    int status = CRYPTO_LIB_SUCCESS;
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_NO_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    SecurityAssociation_t *sa_ptr;
    sa_if->sa_get_from_spi(4, &sa_ptr);
    sa_ptr->sa_state = SA_NONE;
    sa_ptr->abm_len  = 1024;

    TC_t *tc_sdls_processed_frame;
    tc_sdls_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);
    memset(tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

    // Test string              //2003002719C00004000000000000000000000001ABBA571508526C3B9ED27B938C1B7B5F2343FECF
    char    *test_frame_pt_h   = "2003002619C000010000000000000000000013509e78a6ab914dff4d120ea4185622993f210857";
    uint8_t *test_frame_pt_b   = NULL;
    int      test_frame_pt_len = 0;

    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);

    status = Crypto_TC_ProcessSecurity(test_frame_pt_b, &test_frame_pt_len, tc_sdls_processed_frame);

    Crypto_Shutdown();
    free(tc_sdls_processed_frame);
    free(test_frame_pt_b);
    ASSERT_EQ(CRYPTO_LIB_ERR_INVALID_FECF, status);
}

UTEST(TC_PROCESS, IV_REUSE)
{
    // first dont ignore state
    remove("sa_save_file.bin");
    int status = CRYPTO_LIB_SUCCESS;
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_FALSE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_NO_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    SecurityAssociation_t *sa_ptr;
    sa_if->sa_get_from_spi(4, &sa_ptr);
    sa_ptr->sa_state   = SA_OPERATIONAL;
    sa_ptr->abm_len    = 1024;
    sa_ptr->ast        = 0;
    sa_ptr->shsnf_len  = 0;
    sa_ptr->arsn_len   = 0;
    sa_ptr->iv[11]     = 0x00;
    sa_ptr->stmacf_len = 0;

    TC_t *tc_sdls_processed_frame;
    tc_sdls_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);
    memset(tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

    // 000000000000000000001350

    // Test string              //2003002719C00004000000000000000000000001ABBA571508526C3B9ED27B938C1B7B5F2343FECF
    char    *test_frame_pt_h   = "2003002719C000040000000000000000000000013509e78a6ab914dff4d12ea4185622993f2120DD";
    uint8_t *test_frame_pt_b   = NULL;
    int      test_frame_pt_len = 0;

    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);

    uint8_t original_iv[MAX_IV_LEN];
    memcpy(original_iv, sa_ptr->iv, sizeof(original_iv));

    status = Crypto_TC_ProcessSecurity(test_frame_pt_b, &test_frame_pt_len, tc_sdls_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_INVALID_SA_CONFIGURATION, status);
    ASSERT_EQ(0, memcmp(original_iv, sa_ptr->iv, sizeof(original_iv)));

    Crypto_Shutdown();
    free(tc_sdls_processed_frame);
    free(test_frame_pt_b);
}

UTEST(TC_PROCESS, SA_CREATE_SPI_OOB_AND_VALID)
{
    remove("sa_save_file.bin");
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);

    int32_t status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface sa_if = get_sa_interface_inmemory();

    TC_t tc_frame;
    memset(&tc_frame, 0, sizeof(tc_frame));
    tc_frame.tc_sec_header.spi = 0;
    memset(sdls_frame.tlv_pdu.data, 0, sizeof(sdls_frame.tlv_pdu.data));

    // SPI == NUM_SA is out of range for sa_create
    sdls_frame.tlv_pdu.data[0] = (uint8_t)((NUM_SA >> 8) & 0xFF);
    sdls_frame.tlv_pdu.data[1] = (uint8_t)(NUM_SA & 0xFF);
    status                     = sa_if->sa_create(&tc_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_SPI_INDEX_OOB, status);

    // Valid SPI still takes the create path (minimal zeroed PDU payload)
    sdls_frame.tlv_pdu.data[0] = 0x00;
    sdls_frame.tlv_pdu.data[1] = 0x01;
    status                     = sa_if->sa_create(&tc_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    Crypto_Shutdown();
}

UTEST(TC_PROCESS, TC_PROCESS_NULL_IV)
{
    // first dont ignore state
    remove("sa_save_file.bin");
    int status = CRYPTO_LIB_SUCCESS;
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_FALSE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_HAS_FECF, TC_NO_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    SaInterface sa_if = get_sa_interface_inmemory();
    SecurityAssociation_t *sa_ptr;
    sa_if->sa_get_from_spi(4, &sa_ptr);
    sa_ptr->sa_state = SA_NONE;
    sa_ptr->abm_len  = 1024;
    sa_if->sa_get_from_spi(1, &sa_ptr);
    sa_ptr->null_iv = IV_NULL_TRUE;

    TC_t *tc_sdls_processed_frame;
    tc_sdls_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);
    memset(tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

    // Test string              //2003002719C00004000000000000000000000001ABBA571508526C3B9ED27B938C1B7B5F2343FECF
    char    *test_frame_pt_h   = "2003002619C000010000000000000000000013509e78a6ab914dff4d120ea4185622993f210857";
    uint8_t *test_frame_pt_b   = NULL;
    int      test_frame_pt_len = 0;

    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);

    status = Crypto_TC_ProcessSecurity(test_frame_pt_b, &test_frame_pt_len, tc_sdls_processed_frame);

    Crypto_Shutdown();
    free(tc_sdls_processed_frame);
    free(test_frame_pt_b);
    ASSERT_EQ(CRYPTO_LIB_ERR_NULL_IV, status);
}

UTEST(TC_PROCESS, LARGE_PAD)
{
    remove("sa_save_file.bin");
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_TRUE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_FALSE, 0x3F,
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
    int32_t status = Crypto_Init();

    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    TC_t *tc_sdls_processed_frame;
    tc_sdls_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);
    memset(tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

    char    *test_frame_pt_h   = "2003003700000004000000000000000000000000FFFF341FCD0C33C83D836E22CDE670697CD1A53B"
                                 "3279FD57A84861A96C578CB47A629426";
    uint8_t *test_frame_pt_b   = NULL;
    int      test_frame_pt_len = 0;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;
    sa_if->sa_get_from_spi(4, &test_association);
    test_association->arsn_len       = 0;
    test_association->shsnf_len      = 0;
    test_association->shplf_len      = 2;
    test_association->ast            = 0;
    test_association->stmacf_len     = 0;
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->ekid           = 130;
    test_association->gvcid_blk.tfvn = 0;

    crypto_key_t *ekp = NULL;
    ekp               = key_if->get_key(test_association->ekid);
    ekp->key_state    = KEY_ACTIVE;

    crypto_key_t *akp = NULL;
    akp               = key_if->get_key(test_association->akid);
    akp->key_state    = KEY_ACTIVE;

    // Convert input test frame
    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);

    status = Crypto_TC_ProcessSecurity(test_frame_pt_b, &test_frame_pt_len, tc_sdls_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_PARSED_PADDING, status);

    free(test_frame_pt_b);
    free(tc_sdls_processed_frame);
    Crypto_Shutdown();
}

UTEST(TC_PROCESS, GCM_IV_NO_SHSNF)
{
    remove("sa_save_file.bin");
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_FALSE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 1;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 2;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 3;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    int32_t status = Crypto_Init();

    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    TC_t *tc_sdls_processed_frame;
    tc_sdls_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);
    memset(tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

    char    *test_frame_pt_h   = "2003003500000004000000000000000000000001341FCD0C33C83D836E22CDE670697CD1A53B"
                                 "3279FD57A84861A96C578CB47A629426";
    uint8_t *test_frame_pt_b   = NULL;
    int      test_frame_pt_len = 0;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;
    sa_if->sa_get_from_spi(4, &test_association);
    test_association->ast            = 0;
    test_association->stmacf_len     = 0;
    test_association->shplf_len      = 0;
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->ekid           = 130;
    test_association->gvcid_blk.tfvn = 0;

    crypto_key_t *ekp = NULL;
    ekp               = key_if->get_key(test_association->ekid);
    ekp->key_state    = KEY_ACTIVE;

    crypto_key_t *akp = NULL;
    akp               = key_if->get_key(test_association->akid);
    akp->key_state    = KEY_ACTIVE;

    // Convert input test frame
    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);

    uint8_t original_iv[MAX_IV_LEN];
    memcpy(original_iv, test_association->iv, sizeof(original_iv));

    status = Crypto_TC_ProcessSecurity(test_frame_pt_b, &test_frame_pt_len, tc_sdls_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_INVALID_SA_CONFIGURATION, status);
    ASSERT_EQ(0, memcmp(original_iv, test_association->iv, sizeof(original_iv)));

    free(test_frame_pt_b);
    free(tc_sdls_processed_frame);
    Crypto_Shutdown();
}

UTEST(TC_PROCESS, KEY_LENGTH_ERROR)
{
    remove("sa_save_file.bin");
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_FALSE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 1;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 2;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 3;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    int32_t status = Crypto_Init();

    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    TC_t *tc_sdls_processed_frame;
    tc_sdls_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);
    memset(tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

    char    *test_frame_pt_h   = "2003003500000003000000000000000000000001341FCD0C33C83D836E22CDE670697CD1A53B"
                                 "3279FD57A84861A96C578CB47A629426";
    uint8_t *test_frame_pt_b   = NULL;
    int      test_frame_pt_len = 0;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;
    sa_if->sa_get_from_spi(3, &test_association);
    test_association->ast        = 1;
    test_association->stmacf_len = 16;
    test_association->shplf_len  = 0;
    test_association->sa_state   = SA_OPERATIONAL;
    test_association->abm_len    = ABM_SIZE;
    memset(test_association->abm, 0x00, ABM_SIZE);

    crypto_key_t *ekp = NULL;
    ekp               = key_if->get_key(test_association->ekid);
    ekp->key_state    = KEY_ACTIVE;
    ekp->key_len      = 1;

    crypto_key_t *akp = NULL;
    akp               = key_if->get_key(test_association->akid);
    akp->key_state    = KEY_ACTIVE;
    akp->key_len      = 1;

    // Convert input test frame
    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);

    status = Crypto_TC_ProcessSecurity(test_frame_pt_b, &test_frame_pt_len, tc_sdls_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_LENGTH_ERROR, status);

    free(test_frame_pt_b);
    free(tc_sdls_processed_frame);
    Crypto_Shutdown();
}

UTEST(TC_PROCESS, PAD_UNDERFLOW_ERROR)
{
    remove("sa_save_file.bin");
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_FALSE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 1;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 2;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 3;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    int32_t status = Crypto_Init();

    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    TC_t *tc_sdls_processed_frame;
    tc_sdls_processed_frame = malloc(sizeof(uint8_t) * TC_SIZE);
    memset(tc_sdls_processed_frame, 0, (sizeof(uint8_t) * TC_SIZE));

    char    *test_frame_pt_h   = "2003001A0000000600000000000000000000000000000001100000";
    uint8_t *test_frame_pt_b   = NULL;
    int      test_frame_pt_len = 0;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;
    sa_if->sa_get_from_spi(6, &test_association);
    test_association->sa_state = SA_OPERATIONAL;
    test_association->ekid     = 2;

    crypto_key_t *ekp = NULL;
    ekp               = key_if->get_key(test_association->ekid);
    ekp->key_state    = KEY_ACTIVE;

    // Convert input test frame
    hex_conversion(test_frame_pt_h, (char **)&test_frame_pt_b, &test_frame_pt_len);

    status = Crypto_TC_ProcessSecurity(test_frame_pt_b, &test_frame_pt_len, tc_sdls_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_PARSED_PADDING, status);

    free(test_frame_pt_b);
    free(tc_sdls_processed_frame);
    Crypto_Shutdown();
}

UTEST_MAIN();
