#include "ut_ep_mc.h"
#include "crypto.h"
#include "crypto_error.h"
#include "sa_interface.h"
#include "utest.h"

UTEST(EP_MC, MC_REGULAR_PING)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_0_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 25, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_0_Managed_Parameters);

    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface sa_if = get_sa_interface_inmemory();

    status = CRYPTO_LIB_SUCCESS;

    // NOTE: Added Transfer Frame header to the plaintext
    char *buffer_PING_h = "2003001800ff00001980d2c70008197f0b00310020b1fe3128";
    //                    |2003001a00| = Primary Header
    //                              |ff| = Ext. Procs
    //                                |0000| = SPI
    //                                    |0000| = ARSN
    //                                        |1980| = CryptoLib App ID
    //                                            |d2c7| = seq, pktid
    //                                                |0008| = pkt_length
    //                                                    |197f| = pusv, ack, st
    //                                                        |0b00| = sst, sid, spare
    //                                                            |31| = PDU Tag
    //                                                              |0020| = PDU Length
    //                                                                  |b1fe3128| = PDU Data

    uint8_t *buffer_PING_b   = NULL;
    int      buffer_PING_len = 0;

    // Setup Processed Frame For Decryption
    TC_t tc_nist_processed_frame;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;

    // Modify SA 0
    sa_if->sa_get_from_spi(0, &test_association);
    test_association->shivf_len      = 0;
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->iv_len         = 12;
    test_association->shsnf_len      = 0;
    test_association->arsnw          = 5;
    test_association->arsnw_len      = 1;
    test_association->arsn_len       = 0;
    test_association->gvcid_blk.scid = SCID & 0x3FF;

    // Modify SA 6
    sa_if->sa_get_from_spi(6, &test_association);
    test_association->sa_state  = SA_UNKEYED;
    test_association->arsn_len  = 0;
    test_association->shsnf_len = 0;

    // Convert frames that will be processed
    hex_conversion(buffer_PING_h, (char **)&buffer_PING_b, &buffer_PING_len);

    status = Crypto_TC_ProcessSecurity(buffer_PING_b, &buffer_PING_len, &tc_nist_processed_frame);
    // ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    printf("\n");

    // Check reply values
    uint16_t reply_length = 0;
    uint8_t  sdls_ep_reply_local[1024];
    status = Crypto_Get_Sdls_Ep_Reply(&sdls_ep_reply_local[0], &reply_length);
    // Expect success
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    // Print local copy
    printf("SDLS Reply LOCAL:  0x");
    for (int i = 0; i < reply_length; i++)
    {
        printf("%02X", sdls_ep_reply_local[i]);
    }
    printf("\n\n");
    // Print Global copy for sanity check
    Crypto_Print_Sdls_Ep_Reply();

    // Let's compare everything.
    for (int i = 0; i < reply_length; i++)
    {
        ASSERT_EQ(sdls_ep_reply[i], sdls_ep_reply_local[i]);
    }

    Crypto_Shutdown();

    free(buffer_PING_b);
}

UTEST(EP_MC, MC_STATUS)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_0_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 25, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_0_Managed_Parameters);

    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface sa_if = get_sa_interface_inmemory();

    status = CRYPTO_LIB_SUCCESS;

    // NOTE: Added Transfer Frame header to the plaintext
    char *buffer_STATUS_h = "2003001800ff00001980d2c70008197f0b00320020b1fe3128";

    uint8_t *buffer_STATUS_b   = NULL;
    int      buffer_STATUS_len = 0;

    // Setup Processed Frame For Decryption
    TC_t tc_nist_processed_frame;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;

    // Modify SA 0
    sa_if->sa_get_from_spi(0, &test_association);
    test_association->shivf_len      = 0;
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->iv_len         = 12;
    test_association->shsnf_len      = 0;
    test_association->arsnw          = 5;
    test_association->arsnw_len      = 1;
    test_association->arsn_len       = 0;
    test_association->gvcid_blk.scid = SCID & 0x3FF;

    // Modify SA 6
    sa_if->sa_get_from_spi(6, &test_association);
    test_association->sa_state = SA_UNKEYED;

    // Convert frames that will be processed
    hex_conversion(buffer_STATUS_h, (char **)&buffer_STATUS_b, &buffer_STATUS_len);

    status = Crypto_TC_ProcessSecurity(buffer_STATUS_b, &buffer_STATUS_len, &tc_nist_processed_frame);
    // ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    printf("\n");

    // Check reply values
    uint16_t reply_length = 0;
    uint8_t  sdls_ep_reply_local[1024];
    status = Crypto_Get_Sdls_Ep_Reply(&sdls_ep_reply_local[0], &reply_length);
    // Expect success
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    // Print local copy
    printf("SDLS Reply LOCAL:  0x");
    for (int i = 0; i < reply_length; i++)
    {
        printf("%02X", sdls_ep_reply_local[i]);
    }
    printf("\n\n");
    // Print Global copy for sanity check
    Crypto_Print_Sdls_Ep_Reply();

    // Let's compare everything.
    for (int i = 0; i < reply_length; i++)
    {
        ASSERT_EQ(sdls_ep_reply[i], sdls_ep_reply_local[i]);
    }

    Crypto_Shutdown();

    free(buffer_STATUS_b);
}

UTEST(EP_MC, MC_DUMP)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_0_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 25, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_0_Managed_Parameters);

    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface sa_if = get_sa_interface_inmemory();

    status = CRYPTO_LIB_SUCCESS;

    char *buffer_DUMP_h = "2003001800ff00001980d2c70008197f0b00330020b1fe3128";

    uint8_t *buffer_DUMP_b   = NULL;
    int      buffer_DUMP_len = 0;

    // Setup Processed Frame For Decryption
    TC_t tc_nist_processed_frame;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;

    // Modify SA 0
    sa_if->sa_get_from_spi(0, &test_association);
    test_association->shivf_len      = 0;
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->iv_len         = 12;
    test_association->shsnf_len      = 0;
    test_association->arsnw          = 5;
    test_association->arsnw_len      = 1;
    test_association->arsn_len       = 0;
    test_association->gvcid_blk.scid = SCID & 0x3FF;

    // Modify SA 6
    sa_if->sa_get_from_spi(6, &test_association);
    test_association->sa_state = SA_UNKEYED;

    // Convert frames that will be processed
    hex_conversion(buffer_DUMP_h, (char **)&buffer_DUMP_b, &buffer_DUMP_len);

    status = Crypto_TC_ProcessSecurity(buffer_DUMP_b, &buffer_DUMP_len, &tc_nist_processed_frame);
    // ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    printf("\n");

    // Check reply values
    uint16_t reply_length = 0;
    uint8_t  sdls_ep_reply_local[1024];
    status = Crypto_Get_Sdls_Ep_Reply(&sdls_ep_reply_local[0], &reply_length);
    // Expect success
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    // Print local copy
    printf("SDLS Reply LOCAL:  0x");
    for (int i = 0; i < reply_length; i++)
    {
        printf("%02X", sdls_ep_reply_local[i]);
    }
    printf("\n\n");
    // Print Global copy for sanity check
    Crypto_Print_Sdls_Ep_Reply();

    // Let's compare everything.
    for (int i = 0; i < reply_length; i++)
    {
        ASSERT_EQ(sdls_ep_reply[i], sdls_ep_reply_local[i]);
    }

    Crypto_Shutdown();

    free(buffer_DUMP_b);
}

UTEST(EP_MC, MC_ERASE)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_0_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 25, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_0_Managed_Parameters);

    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface sa_if = get_sa_interface_inmemory();

    status = CRYPTO_LIB_SUCCESS;

    // NOTE: Added Transfer Frame header to the plaintext
    char *buffer_ERASE_h = "2003001800ff00001980d2c70008197f0b00340020b1fe3128";

    uint8_t *buffer_ERASE_b   = NULL;
    int      buffer_ERASE_len = 0;

    // Setup Processed Frame For Decryption
    TC_t tc_nist_processed_frame;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;

    // Modify SA 0
    sa_if->sa_get_from_spi(0, &test_association);
    test_association->shivf_len      = 0;
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->iv_len         = 12;
    test_association->shsnf_len      = 0;
    test_association->arsnw          = 5;
    test_association->arsnw_len      = 1;
    test_association->arsn_len       = 0;
    test_association->gvcid_blk.scid = SCID & 0x3FF;

    // Modify SA 6
    sa_if->sa_get_from_spi(6, &test_association);
    test_association->sa_state = SA_UNKEYED;

    // Convert frames that will be processed
    hex_conversion(buffer_ERASE_h, (char **)&buffer_ERASE_b, &buffer_ERASE_len);

    status = Crypto_TC_ProcessSecurity(buffer_ERASE_b, &buffer_ERASE_len, &tc_nist_processed_frame);
    // ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    printf("\n");

    // Check reply values
    uint16_t reply_length = 0;
    uint8_t  sdls_ep_reply_local[1024];
    status = Crypto_Get_Sdls_Ep_Reply(&sdls_ep_reply_local[0], &reply_length);
    // Expect success
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    // Print local copy
    printf("SDLS Reply LOCAL:  0x");
    for (int i = 0; i < reply_length; i++)
    {
        printf("%02X", sdls_ep_reply_local[i]);
    }
    printf("\n\n");
    // Print Global copy for sanity check
    Crypto_Print_Sdls_Ep_Reply();

    // Let's compare everything.
    for (int i = 0; i < reply_length; i++)
    {
        ASSERT_EQ(sdls_ep_reply[i], sdls_ep_reply_local[i]);
    }

    Crypto_Shutdown();

    free(buffer_ERASE_b);
}

UTEST(EP_MC, MC_SELF_TEST)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_0_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 25, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_0_Managed_Parameters);

    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface sa_if = get_sa_interface_inmemory();

    status = CRYPTO_LIB_SUCCESS;

    // NOTE: Added Transfer Frame header to the plaintext
    char *buffer_SELF_h = "2003001800ff00001980d2c70008197f0b00350020b1fe3128";

    uint8_t *buffer_SELF_b   = NULL;
    int      buffer_SELF_len = 0;

    // Setup Processed Frame For Decryption
    TC_t tc_nist_processed_frame;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;

    // Modify SA 0
    sa_if->sa_get_from_spi(0, &test_association);
    sa_if->sa_get_from_spi(0, &test_association);
    test_association->shivf_len      = 0;
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->iv_len         = 12;
    test_association->shsnf_len      = 0;
    test_association->arsnw          = 5;
    test_association->arsnw_len      = 1;
    test_association->arsn_len       = 0;
    test_association->gvcid_blk.scid = SCID & 0x3FF;

    // Modify SA 6
    sa_if->sa_get_from_spi(6, &test_association);
    test_association->sa_state = SA_UNKEYED;

    // Convert frames that will be processed
    hex_conversion(buffer_SELF_h, (char **)&buffer_SELF_b, &buffer_SELF_len);

    status = Crypto_TC_ProcessSecurity(buffer_SELF_b, &buffer_SELF_len, &tc_nist_processed_frame);
    // ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    ASSERT_EQ(status, CRYPTO_LIB_SUCCESS);

    printf("\n");

    // Check reply values
    uint16_t reply_length = 0;
    uint8_t  sdls_ep_reply_local[1024];
    status = Crypto_Get_Sdls_Ep_Reply(&sdls_ep_reply_local[0], &reply_length);
    // Expect success
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    // Print local copy
    printf("SDLS Reply LOCAL:  0x");
    for (int i = 0; i < reply_length; i++)
    {
        printf("%02X", sdls_ep_reply_local[i]);
    }
    printf("\n\n");
    // Print Global copy for sanity check
    Crypto_Print_Sdls_Ep_Reply();

    // Let's compare everything.
    for (int i = 0; i < reply_length; i++)
    {
        ASSERT_EQ(sdls_ep_reply[i], sdls_ep_reply_local[i]);
    }

    Crypto_Shutdown();

    free(buffer_SELF_b);
}

UTEST(EP_MC, MC_ALARM_FLAG_RESET)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_0_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 25, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_0_Managed_Parameters);

    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface sa_if = get_sa_interface_inmemory();

    status = CRYPTO_LIB_SUCCESS;

    // NOTE: Added Transfer Frame header to the plaintext
    char *buffer_ALARM_h = "2003001800ff00001980d2c70008197f0b00370020b1fe3128";

    uint8_t *buffer_ALARM_b   = NULL;
    int      buffer_ALARM_len = 0;

    // Setup Processed Frame For Decryption
    TC_t tc_nist_processed_frame;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;

    // Modify SA 0
    sa_if->sa_get_from_spi(0, &test_association);
    test_association->shivf_len      = 0;
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->iv_len         = 12;
    test_association->shsnf_len      = 0;
    test_association->arsnw          = 5;
    test_association->arsnw_len      = 1;
    test_association->arsn_len       = 0;
    test_association->gvcid_blk.scid = SCID & 0x3FF;

    // Modify SA 6
    sa_if->sa_get_from_spi(6, &test_association);
    test_association->sa_state = SA_UNKEYED;

    // Convert frames that will be processed
    hex_conversion(buffer_ALARM_h, (char **)&buffer_ALARM_b, &buffer_ALARM_len);

    status = Crypto_TC_ProcessSecurity(buffer_ALARM_b, &buffer_ALARM_len, &tc_nist_processed_frame);
    // ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    printf("\n");
    Crypto_Shutdown();

    free(buffer_ALARM_b);
}

UTEST(EP_MC, MC_LOG_FULL)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_0_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 25, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_0_Managed_Parameters);

    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    uint8_t ingest = 0;

    // Start from an empty log
    status = Crypto_MC_erase(&ingest);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    ASSERT_EQ(0, log_count);
    ASSERT_EQ(LOG_SIZE, log_summary.rs);

    // OTAR PDU with one key block and a master key ID that is out of range
    sdls_frame.tlv_pdu.hdr.pdu_len =
        (SDLS_KEYID_LEN + SDLS_IV_LEN + SDLS_KEYID_LEN + SDLS_KEY_LEN + MAC_SIZE) * BYTE_LEN;
    sdls_frame.tlv_pdu.data[0] = 0xFF;
    sdls_frame.tlv_pdu.data[1] = 0xFF;

    // Each rejected OTAR logs one event, send twice what the log can hold
    for (int i = 0; i < LOG_SIZE * 2; i++)
    {
        status = Crypto_Key_OTAR();
        ASSERT_EQ(CRYPTO_LIB_ERR_KEY_ID_ERROR, status);
    }

    // Log stops at capacity and the summary agrees with it
    ASSERT_EQ(LOG_SIZE, log_count);
    ASSERT_EQ(LOG_SIZE, log_summary.num_se);
    ASSERT_EQ(0, log_summary.rs);

    // Dump the full log
    status = Crypto_MC_dump(&ingest);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    uint16_t reply_length = 0;
    uint8_t  sdls_ep_reply_local[1024];
    status = Crypto_Get_Sdls_Ep_Reply(&sdls_ep_reply_local[0], &reply_length);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    uint16_t hdr_len      = CCSDS_HDR_SIZE + ECSS_PUS_SIZE + SDLS_TLV_HDR_SIZE;
    uint16_t expected_len = hdr_len + (LOG_SIZE * SDLS_MC_DUMP_RPLY_SIZE);
    ASSERT_EQ(expected_len, reply_length);

    // Packet length in the reply header must survive a full dump
    uint16_t pkt_length = reply_length - 1;
    uint8_t  pkt_len_hi = (pkt_length & 0xFF00) >> 8;
    uint8_t  pkt_len_lo = (pkt_length & 0x00FF);
    ASSERT_EQ(pkt_len_hi, sdls_ep_reply_local[4]);
    ASSERT_EQ(pkt_len_lo, sdls_ep_reply_local[5]);

    // Every entry must be present, first to last
    for (int i = 0; i < LOG_SIZE; i++)
    {
        uint16_t idx = hdr_len + (i * SDLS_MC_DUMP_RPLY_SIZE);
        ASSERT_EQ(MKID_INVALID_EID, sdls_ep_reply_local[idx]);
        ASSERT_EQ(0x00, sdls_ep_reply_local[idx + 1]);
        ASSERT_EQ(0x04, sdls_ep_reply_local[idx + 2]);
        ASSERT_EQ(0x4E, sdls_ep_reply_local[idx + 3]);
        ASSERT_EQ(0x41, sdls_ep_reply_local[idx + 4]);
        ASSERT_EQ(0x53, sdls_ep_reply_local[idx + 5]);
        ASSERT_EQ(0x41, sdls_ep_reply_local[idx + 6]);
    }

    Crypto_Shutdown();
}

UTEST_MAIN()