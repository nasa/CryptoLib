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
 *  Unit Tests that macke use of CRYPTO_C functionality on the data.
 **/
#include "ut_crypto.h"
#include "crypto.h"
#include "crypto_error.h"
#include "sa_interface.h"
#include "utest.h"

/**
 * @brief Unit Test: Crypto Calc/Verify CRC16
 **/
UTEST(CRYPTO_C, CALC_CRC16)
{
    remove("sa_save_file.bin");
    char    *data_h     = "2003002000ff000100001980d2c9000e197f0b001b0004000400003040d95e";
    uint8_t *data_b     = NULL;
    int      data_b_len = 0;
    Crypto_Init_TC_Unit_Test();

    hex_conversion(data_h, (char **)&data_b, &data_b_len);

    int      size          = 31;
    uint16_t crc           = 0x00;
    uint16_t validated_crc = 0x73EC;
    crc                    = Crypto_Calc_CRC16(data_b, size);

    printf("CRC = 0x%04x\n", crc);
    ASSERT_EQ(crc, validated_crc);
    free(data_b);
}

/**
 * @brief Unit Test: Crypto Bad CC Flag
 **/
UTEST(CRYPTO_C, BAD_CC_FLAG)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_NO_FECF, TC_NO_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0); Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 1, TC_NO_FECF,
    // TC_NO_SEGMENT_HDRS, TC_OCF_NA, 1024, AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_NO_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 1;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);

    Crypto_Init();
    char *raw_tc_sdls_ping_h   = "3003002000ff000100001980d2c9000e197f0b001b0004000400003040d95ea61a";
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
    ASSERT_EQ(CRYPTO_LIB_ERR_INVALID_CC_FLAG, return_val);
}

#ifdef CRYPTO_EPROC
/**
 * @brief Unit Test: PDU Switch testing
 * @note: TODO: This needs to be reworked to actually better test.
 **/
UTEST(CRYPTO_C, PDU_SWITCH)
{
    remove("sa_save_file.bin");
    int32_t status = CRYPTO_LIB_ERROR;

    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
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

    status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    memset(&sdls_frame, 0, sizeof(sdls_frame));
    sdls_frame.tlv_pdu.hdr.type = PDU_TYPE_COMMAND;
    sdls_frame.tlv_pdu.hdr.uf   = PDU_USER_FLAG_FALSE;
    printf("SG_KEY_MGMT\n");
    sdls_frame.tlv_pdu.hdr.sg = SG_KEY_MGMT;
    // sdls_frame.tlv_pdu.hdr.pid = PID_OTAR;
    uint8_t *ingest = NULL;

    TC_t tc_frame = {0};
    // status = Crypto_PDU(ingest, &tc_frame);
    // ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    sdls_frame.tlv_pdu.hdr.pid = PID_KEY_ACTIVATION;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    sdls_frame.tlv_pdu.hdr.pid = PID_KEY_DEACTIVATION;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    sdls_frame.tlv_pdu.hdr.pid = PID_KEY_VERIFICATION;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    sdls_frame.tlv_pdu.hdr.pid = PID_KEY_DESTRUCTION;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    sdls_frame.tlv_pdu.hdr.pid = PID_KEY_INVENTORY;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTOGRAPHY_UNSUPPORTED_OPERATION_FOR_KEY_RING);

    sdls_frame.tlv_pdu.hdr.pid = SG_KEY_MGMT;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    printf("SG_SA_MGMT\n");
    sdls_frame.tlv_pdu.data[0] = 0;
    sdls_frame.tlv_pdu.data[1] = 0;
    tc_frame.tc_sec_header.spi = 0;
    sdls_frame.tlv_pdu.hdr.sg  = SG_SA_MGMT;
    sdls_frame.tlv_pdu.hdr.pid = PID_CREATE_SA;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_ERR_SDLS_EP_WRONG_SPI);

    sdls_frame.tlv_pdu.hdr.pid = PID_DELETE_SA;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_ERR_SDLS_EP_WRONG_SPI);

    sdls_frame.tlv_pdu.hdr.pid = PID_SET_ARSNW;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_ERR_SDLS_EP_WRONG_SPI);

    sdls_frame.tlv_pdu.hdr.pid = PID_REKEY_SA;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_ERR_SDLS_EP_WRONG_SPI);

    sdls_frame.tlv_pdu.hdr.pid = PID_EXPIRE_SA;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_ERR_SDLS_EP_WRONG_SPI);

    sdls_frame.tlv_pdu.hdr.pid = PID_SET_ARSN;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_ERR_SDLS_EP_WRONG_SPI);

    sdls_frame.tlv_pdu.hdr.pid = PID_START_SA;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    sdls_frame.tlv_pdu.hdr.pid = PID_STOP_SA;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_ERR_SDLS_EP_WRONG_SPI);

    sdls_frame.tlv_pdu.hdr.pid = PID_READ_ARSN;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_ERROR);

    sdls_frame.tlv_pdu.hdr.pid = PID_SA_STATUS;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_ERROR);

    sdls_frame.tlv_pdu.hdr.pid = 0b111;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    printf("SG_SEC_MON_CTRL\n");
    sdls_frame.tlv_pdu.hdr.sg  = SG_SEC_MON_CTRL;
    sdls_frame.tlv_pdu.hdr.pid = PID_LOG_STATUS;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_ERROR);

    sdls_frame.tlv_pdu.hdr.pid = PID_DUMP_LOG;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_ERROR);

    sdls_frame.tlv_pdu.hdr.pid = PID_ERASE_LOG;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_ERROR);

    sdls_frame.tlv_pdu.hdr.pid = PID_SELF_TEST;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_ERROR);

    sdls_frame.tlv_pdu.hdr.pid = PID_ALARM_FLAG;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    sdls_frame.tlv_pdu.hdr.pid = 0b1111;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    printf("UF_TRUE\n");
    sdls_frame.tlv_pdu.hdr.uf  = PDU_USER_FLAG_TRUE;
    sdls_frame.tlv_pdu.hdr.pid = PID_IDLE_FRAME_TRIGGER;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    sdls_frame.tlv_pdu.hdr.pid = PID_TOGGLE_BAD_SPI;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    sdls_frame.tlv_pdu.hdr.pid = PID_TOGGLE_BAD_IV;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    sdls_frame.tlv_pdu.hdr.pid = PID_TOGGLE_BAD_MAC;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    sdls_frame.tlv_pdu.hdr.pid = PID_TOGGLE_BAD_FECF;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    sdls_frame.tlv_pdu.hdr.pid = PID_MODIFY_KEY;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    sdls_frame.tlv_pdu.hdr.pid = PID_MODIFY_ACTIVE_TM;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    sdls_frame.tlv_pdu.hdr.pid = PID_MODIFY_VCID;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_ERROR);

    sdls_frame.tlv_pdu.hdr.pid = 8;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    sdls_frame.hdr.type        = PDU_TYPE_REPLY;
    sdls_frame.tlv_pdu.hdr.pid = 8;
    status                     = Crypto_PDU(ingest, &tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);
}

/**
 * @brief Unit Test: Crypto Extended Procedures PDU Test
 **/
UTEST(CRYPTO_C, EXT_PROC_PDU)
{
    remove("sa_save_file.bin");
    uint8_t *ingest              = NULL;
    TC_t    *tc_frame            = NULL;
    tc_frame                     = malloc(sizeof(uint8_t) * TC_SIZE);
    int32_t status               = CRYPTO_LIB_ERROR;
    crypto_config_tc.has_pus_hdr = TC_NO_PUS_HDR;
    tc_frame->tc_header.vcid     = TC_SDLS_EP_VCID;
    tc_frame->tc_header.fl       = 1;

    status = Crypto_Process_Extended_Procedure_Pdu(tc_frame, ingest, TC_SIZE);
    free(tc_frame);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);
}
#endif // CRYPTO_EPROC

/**
 * @brief Unit Test: Crypto ACS Get Algorithm response
 **/
UTEST(CRYPTO_C, GET_ACS_ALGO)
{
    remove("sa_save_file.bin");
    Crypto_Init_TC_Unit_Test();
    int32_t libgcrypt_algo = -1;
    uint8_t crypto_algo    = CRYPTO_MAC_CMAC_AES256;

    //// Convert CRYPTOAES enum to GCRY_MAC_CMAC_AES
    // libgcrypt_algo = cryptography_if->cryptography_get_acs_algo(crypto_algo);
    // ASSERT_EQ(libgcrypt_algo, GCRY_MAC_CMAC_AES);

    crypto_algo    = 99; // Invalid / unsupported
    libgcrypt_algo = cryptography_if->cryptography_get_acs_algo(crypto_algo);
    ASSERT_EQ(libgcrypt_algo, CRYPTO_LIB_ERR_UNSUPPORTED_ACS);
}

/**
 * @brief Unit Test: Crypto ACS Get Algorithm key length response
 **/
UTEST(CRYPTO_C, GET_ACS_ALGO_KEY_LEN)
{
    remove("sa_save_file.bin");
    int32_t algo_keylen = -1;
    uint8_t crypto_algo = CRYPTO_MAC_CMAC_AES256;
    algo_keylen         = Crypto_Get_ACS_Algo_Keylen(crypto_algo);
    ASSERT_EQ(algo_keylen, 32);

    crypto_algo = CRYPTO_MAC_HMAC_SHA256;
    algo_keylen = Crypto_Get_ACS_Algo_Keylen(crypto_algo);
    ASSERT_EQ(algo_keylen, 32);

    crypto_algo = CRYPTO_MAC_HMAC_SHA512;
    algo_keylen = Crypto_Get_ACS_Algo_Keylen(crypto_algo);
    ASSERT_EQ(algo_keylen, 64);
}

/**
 * @brief Unit Test: Crypto ECS Get Algorithm response
 **/
UTEST(CRYPTO_C, GET_ECS_ALGO)
{
    remove("sa_save_file.bin");
    Crypto_Init_TC_Unit_Test();
    int32_t libgcrypt_algo = -1;
    int8_t  crypto_algo    = CRYPTO_CIPHER_AES256_GCM;

    // Convert CRYPTOAES enum to GCRY_CIPHER_AES256
    // libgcrypt_algo = cryptography_if->cryptography_get_ecs_algo(crypto_algo);
    // ASSERT_EQ(libgcrypt_algo, GCRY_CIPHER_AES256);

    crypto_algo    = 99; // Invalid / unsupported
    libgcrypt_algo = cryptography_if->cryptography_get_ecs_algo(crypto_algo);
    ASSERT_EQ(libgcrypt_algo, CRYPTO_LIB_ERR_UNSUPPORTED_ECS);
}

/**
 * @brief Unit Test: Crypto ECS Get Algorithm key length response
 **/
UTEST(CRYPTO_C, GET_ECS_ALGO_KEY_LEN)
{
    remove("sa_save_file.bin");
    int32_t algo_keylen = -1;
    uint8_t crypto_algo = CRYPTO_CIPHER_AES256_GCM;
    algo_keylen         = Crypto_Get_ACS_Algo_Keylen(crypto_algo);
    ASSERT_EQ(algo_keylen, 32);
}

UTEST(CRYPTO_C, STRUCT_SIZE_VERIFICATION)
{
    ASSERT_EQ(CRYPTO_GVCID_SIZE, (size_t)4);
    ASSERT_EQ(SA_SIZE, (size_t)2350);
    ASSERT_EQ(SDLS_FSR_SIZE, (size_t)4);
    ASSERT_EQ(SDLS_TLV_HDR_SIZE, (size_t)3);
    ASSERT_EQ(SDLS_TLV_SIZE, (size_t)497);
    ASSERT_EQ(SDLS_EKB_SIZE, (size_t)514);
    ASSERT_EQ(SDLS_OTAR_SIZE, (size_t)(2 + IV_SIZE + SDLS_EKB_LEN * 514 + MAC_SIZE));
    ASSERT_EQ(SDLS_KEY_SIZE, (size_t)2);
    ASSERT_EQ(SDLS_KEY_INVENTORY_CMD_SIZE, (size_t)4);
    ASSERT_EQ(SDLS_KEY_INVENTORY_RPLY_SIZE, (size_t)3);
    ASSERT_EQ(SDLS_KEYV_CMD_BLK_SIZE, (size_t)18);
    ASSERT_EQ(SDLS_KEYV_CMD_SIZE, (size_t)(29 * 18));
    ASSERT_EQ(SDLS_KEYV_RPLY_BLK_SIZE, (size_t)30 + MAC_SIZE);
    ASSERT_EQ(SDLS_KEYV_RPLY_SIZE, (size_t)((30 + MAC_SIZE) * 29));
    ASSERT_EQ(SDLS_KEYDB_CMD_SIZE, (size_t)12);
    ASSERT_EQ(SDLS_KEYDB_RPLY_SIZE, (size_t)38);
    ASSERT_EQ(SDLS_SA_STATUS_RPLY_SIZE, (size_t)3);
    ASSERT_EQ(SDLS_SA_READ_ARSN_RPLY_SIZE, (size_t)22);
    ASSERT_EQ(SDLS_MC_LOG_RPLY_SIZE, (size_t)4);
    ASSERT_EQ(SDLS_MC_DUMP_RPLY_SIZE, (size_t)7);
    ASSERT_EQ(SDLS_MC_DUMP_BLK_RPLY_SIZE, (size_t)(7 * 50));
    ASSERT_EQ(SDLS_MC_ST_RPLY_SIZE, (size_t)1);
    ASSERT_EQ(SDLS_MC_SN_RPLY_SIZE, (size_t)16);
    ASSERT_EQ(TC_FRAME_PRIMARYHEADER_STRUCT_SIZE, (size_t)5);
    ASSERT_EQ(TC_FRAME_SECHEADER_SIZE, (size_t)40);
    ASSERT_EQ(TC_FRAME_SECTRAILER_SIZE, (size_t)MAC_SIZE + 3);
    ASSERT_EQ(TC_SIZE, (size_t)(5 + 40 + MAC_SIZE + 3 + 2 + 1019));
    ASSERT_EQ(CCSDS_HDR_SIZE, (size_t)6);
    ASSERT_EQ(ECSS_PUS_SIZE, (size_t)4);
    ASSERT_EQ(CCSDS_SIZE, (size_t)(6 + 4 + 497));
    ASSERT_EQ(TELEMETRY_FRAME_OCF_CLCW_SIZE, (size_t)4);
    ASSERT_EQ(TELEMETRY_FRAME_OCF_FSR_SIZE, (size_t)4);
    ASSERT_EQ(TM_FRAME_PRIMARYHEADER_SIZE, (size_t)6);
    ASSERT_EQ(TM_FRAME_SECHEADER_SIZE, (size_t)39);
    ASSERT_EQ(TM_FRAME_SECTRAILER_SIZE, (size_t)MAC_SIZE + 8);
    ASSERT_EQ(TM_SIZE, (size_t)(6 + 39 + 1786 + MAC_SIZE + 8 + 2));
    ASSERT_EQ(AOS_FRAME_PRIMARYHEADER_SIZE, (size_t)13);
    ASSERT_EQ(AOS_FRAME_SECHEADER_SIZE, (size_t)71);
    ASSERT_EQ(AOS_FRAME_SECTRAILER_SIZE, (size_t)MAC_SIZE + 8);
    ASSERT_EQ(AOS_SIZE, (size_t)(13 + 71 + 1786 + MAC_SIZE + 8 + 2));
}

#ifndef CRYPTO_EPROC
UTEST(CRYPTO_C, OTAR_0_140_142_FAIL_TEST)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_0_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_0_Managed_Parameters);

    TCGvcidManagedParameters_t TC_1_Managed_Parameters = {0, 0x0003, 1, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_1_Managed_Parameters);

    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface sa_if = get_sa_interface_inmemory();

    status = CRYPTO_LIB_SUCCESS;

    // NOTE: Added Transfer Frame header to the plaintext
    char *buffer_nist_key_h = "000102030405060708090A0B0C0D0E0F000102030405060708090A0B0C0D0E0F";
    // char* buffer_nist_iv_h = "b6ac8e4963f49207ffd6374b"; // The last valid IV that was seen by the SA
    char *buffer_OTAR_h =
        "2003009e00ff000000001980d037008c197f0b000100840001344892bbc54f5395297d4c37172f2a3c46f6a81c1349e9e26ac80985d8bb"
        "d55a5814c662e49fba52f99ba09558cd21cf268b8e50b2184137e80f76122034c580464e2f06d2659a50508bdfe9e9a55990ba4148af89"
        "6d8a6eebe8b5d2258685d4ce217a20174fdd4f0efac62758c51b04e55710a47209c923b641d19a39001f9e986166f5ffd95555";

    uint8_t *buffer_nist_key_b, *buffer_OTAR_b    = NULL;
    int      buffer_nist_key_len, buffer_OTAR_len = 0;

    // Setup Processed Frame For Decryption
    TC_t tc_nist_processed_frame;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;

    // Activate SA 0
    sa_if->sa_get_from_spi(0, &test_association);
    test_association->sa_state  = SA_OPERATIONAL;
    test_association->ecs_len   = 1;
    test_association->ecs       = CRYPTO_CIPHER_NONE;
    test_association->est       = 0;
    test_association->ast       = 0;
    test_association->shsnf_len = 2;
    test_association->arsn_len  = 2;
    test_association->arsnw     = 5;
    test_association->iv_len    = 0;
    test_association->shivf_len = 0;

    // Insert key into keyring of SA 9
    hex_conversion(buffer_nist_key_h, (char **)&buffer_nist_key_b, &buffer_nist_key_len);

    // Convert frames that will be processed
    hex_conversion(buffer_OTAR_h, (char **)&buffer_OTAR_b, &buffer_OTAR_len);
    // Convert/Set input IV

    // Expect success on next valid IV && ARSN
    printf(KGRN "Checking  next valid IV && valid ARSN... should be able to receive it... \n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_OTAR_b, &buffer_OTAR_len, &tc_nist_processed_frame);
    ASSERT_NE(CRYPTO_LIB_SUCCESS, status);

    printf("\n");
    Crypto_Shutdown();
    free(buffer_nist_key_b);
    free(buffer_OTAR_b);
}
#endif // CRYPTO_EPROC

/**
 * @brief Unit Test: AES-GCM anti-replay partial-IV slice handling with static non-transmitted prefix
 **/
UTEST(CRYPTO_C, ANTI_REPLAY_GCM_PARTIAL_IV_STATIC_PREFIX)
{
    remove("sa_save_file.bin");
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Init_TC_Unit_Test());

    SecurityAssociation_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.ecs       = CRYPTO_CIPHER_AES256_GCM;
    sa.iv_len    = 12;
    sa.shivf_len = 4;
    sa.arsnw     = 5;
    sa.null_iv   = IV_NULL_FALSE;
    sa.null_arsn = ARSN_NULL_FALSE;
    sa.arsn_len  = 0;
    sa.shsnf_len = 0;

    const uint8_t static_prefix[8] = {0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x08};
    memcpy(sa.iv, static_prefix, sizeof(static_prefix));
    sa.iv[8]  = 0x00;
    sa.iv[9]  = 0x00;
    sa.iv[10] = 0x00;
    sa.iv[11] = 0x01;

    uint8_t rx_iv[IV_SIZE];
    uint8_t arsn_buf[ARSN_SIZE];
    memset(rx_iv, 0, sizeof(rx_iv));
    memset(arsn_buf, 0, sizeof(arsn_buf));
    memcpy(rx_iv, static_prefix, sizeof(static_prefix));

    // Sequential valid partial-IV frames: counter 1 -> 2 -> 3 must succeed
    rx_iv[11]      = 0x02;
    int32_t status = Crypto_Check_Anti_Replay(&sa, arsn_buf, rx_iv, SA_INCREMENT_NONTRANSMITTED_IV_FALSE);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    ASSERT_EQ(0, memcmp(sa.iv, rx_iv, sa.iv_len));

    rx_iv[11] = 0x03;
    status    = Crypto_Check_Anti_Replay(&sa, arsn_buf, rx_iv, SA_INCREMENT_NONTRANSMITTED_IV_FALSE);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    ASSERT_EQ(0, memcmp(sa.iv, rx_iv, sa.iv_len));

    // Replayed counter 3 must fail closed and leave stored IV unchanged
    status = Crypto_Check_Anti_Replay(&sa, arsn_buf, rx_iv, SA_INCREMENT_NONTRANSMITTED_IV_FALSE);
    ASSERT_EQ(CRYPTO_LIB_ERR_IV_OUTSIDE_WINDOW, status);
    ASSERT_EQ(0x03, sa.iv[11]);

    // Out-of-window counter 9 (delta 6 > arsnw 5) must fail closed
    rx_iv[11] = 0x09;
    status    = Crypto_Check_Anti_Replay(&sa, arsn_buf, rx_iv, SA_INCREMENT_NONTRANSMITTED_IV_FALSE);
    ASSERT_EQ(CRYPTO_LIB_ERR_IV_OUTSIDE_WINDOW, status);
    ASSERT_EQ(0x03, sa.iv[11]);

    // Rollover of transmitted 4-byte suffix must succeed while keeping static prefix intact
    sa.iv[8]  = 0xFF;
    sa.iv[9]  = 0xFF;
    sa.iv[10] = 0xFF;
    sa.iv[11] = 0xFE;
    rx_iv[8]  = 0xFF;
    rx_iv[9]  = 0xFF;
    rx_iv[10] = 0xFF;
    rx_iv[11] = 0xFF;
    status    = Crypto_Check_Anti_Replay(&sa, arsn_buf, rx_iv, SA_INCREMENT_NONTRANSMITTED_IV_FALSE);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    rx_iv[8]  = 0x00;
    rx_iv[9]  = 0x00;
    rx_iv[10] = 0x00;
    rx_iv[11] = 0x00;
    status    = Crypto_Check_Anti_Replay(&sa, arsn_buf, rx_iv, SA_INCREMENT_NONTRANSMITTED_IV_FALSE);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    ASSERT_EQ(0, memcmp(sa.iv, static_prefix, sizeof(static_prefix)));
    ASSERT_EQ(0x00, sa.iv[11]);

    // Rollover-zone replay regression: zero prefix with suffix near rollover must still reject replay
    SecurityAssociation_t sa_rollover;
    memset(&sa_rollover, 0, sizeof(sa_rollover));
    sa_rollover.ecs       = CRYPTO_CIPHER_AES256_GCM;
    sa_rollover.iv_len    = 12;
    sa_rollover.shivf_len = 6;
    sa_rollover.arsnw     = 5;
    sa_rollover.iv[6]     = 0xFF;
    sa_rollover.iv[7]     = 0xFF;
    sa_rollover.iv[8]     = 0xFF;
    sa_rollover.iv[9]     = 0xFF;
    sa_rollover.iv[10]    = 0xFF;
    sa_rollover.iv[11]    = 0xFD;
    uint8_t replay_iv[IV_SIZE];
    memcpy(replay_iv, sa_rollover.iv, IV_SIZE);
    int8_t iv_valid = -1;
    status = Crypto_Check_Anti_Replay_GCM(&sa_rollover, replay_iv, &iv_valid, SA_INCREMENT_NONTRANSMITTED_IV_FALSE);
    ASSERT_EQ(CRYPTO_LIB_ERR_IV_OUTSIDE_WINDOW, status);
    ASSERT_EQ(-1, iv_valid);

    // Invalid SA config: shivf_len > iv_len must fail closed before pointer arithmetic
    sa.iv_len    = 8;
    sa.shivf_len = 12;
    iv_valid     = -1;
    status       = Crypto_Check_Anti_Replay_GCM(&sa, rx_iv, &iv_valid, SA_INCREMENT_NONTRANSMITTED_IV_FALSE);
    ASSERT_EQ(CRYPTO_LIB_ERR_IV_LEN_SHORTER_THAN_SEC_HEADER_LENGTH, status);
    ASSERT_EQ(-1, iv_valid);

    // Invalid SA config: shivf_len == 0 with static non-transmitted IV must fail closed
    sa.iv_len    = 12;
    sa.shivf_len = 0;
    iv_valid     = -1;
    status       = Crypto_Check_Anti_Replay_GCM(&sa, rx_iv, &iv_valid, SA_INCREMENT_NONTRANSMITTED_IV_FALSE);
    ASSERT_EQ(CRYPTO_LIB_ERR_INVALID_SA_IV_CONFIG, status);
    ASSERT_EQ(-1, iv_valid);

    // NULL pointer guards on Crypto_Check_Anti_Replay_GCM
    sa.shivf_len = 4;
    ASSERT_EQ(CRYPTO_LIB_ERR_NULL_BUFFER,
              Crypto_Check_Anti_Replay_GCM(NULL, rx_iv, &iv_valid, SA_INCREMENT_NONTRANSMITTED_IV_FALSE));
    ASSERT_EQ(CRYPTO_LIB_ERR_NULL_BUFFER,
              Crypto_Check_Anti_Replay_GCM(&sa, rx_iv, NULL, SA_INCREMENT_NONTRANSMITTED_IV_FALSE));
    ASSERT_EQ(CRYPTO_LIB_ERR_NULL_IV,
              Crypto_Check_Anti_Replay_GCM(&sa, NULL, &iv_valid, SA_INCREMENT_NONTRANSMITTED_IV_FALSE));

    Crypto_Shutdown();
}

UTEST_MAIN();