#include "ut_ep_key_mgmt.h"
#include "crypto.h"
#include "crypto_error.h"
#include "sa_interface.h"
#include "utest.h"

UTEST(EP_KEY_MGMT, OTAR_0_140_142)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_0_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 157, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_0_Managed_Parameters);

    TCGvcidManagedParameters_t TC_1_Managed_Parameters = {0, 0x0003, 1, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 157, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_1_Managed_Parameters);

    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface sa_if = get_sa_interface_inmemory();

    status = CRYPTO_LIB_SUCCESS;

    // NOTE: Added Transfer Frame header to the plaintext
    char *buffer_nist_key_h = "000102030405060708090A0B0C0D0E0F000102030405060708090A0B0C0D0E0F";
    // char* buffer_nist_iv_h = "b6ac8e4963f49207ffd6374b"; // The last valid IV that was seen by the SA
    char *buffer_OTAR_h =
        "2003009e00ff000000001980d037008c197f0b000104400000344892bbc54f5395297d4c37172f2a3c46f6a81c1349e9e26ac80985d8bb"
        "d55a5814c662e49fba52f99ba09558cd21cf268b8e50b2184137e80f76122034c580464e2f06d2659a50508bdfe9e9a55990ba4148"
        "af896d8a6eebe8b5d2258685d4ce217a20174fdd4f0efac62758c51b04e55710a47209c923b641d19a39001f9e986166f5ffd9";

    uint8_t *buffer_nist_key_b, *buffer_OTAR_b    = NULL;
    int      buffer_nist_key_len, buffer_OTAR_len = 0;

    // Setup Processed Frame For Decryption
    TC_t tc_nist_processed_frame;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;

    // Activate SA 0
    sa_if->sa_get_from_spi(0, &test_association);
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->ecs_len        = 1;
    test_association->ecs            = CRYPTO_CIPHER_NONE;
    test_association->est            = 0;
    test_association->ast            = 0;
    test_association->shsnf_len      = 0;
    test_association->arsn_len       = 0;
    test_association->arsnw          = 5;
    test_association->iv_len         = 0;
    test_association->shivf_len      = 0;
    test_association->gvcid_blk.tfvn = 0;
    test_association->gvcid_blk.scid = 3;
    test_association->gvcid_blk.vcid = 0;

    // Insert key into keyring of SA 9
    hex_conversion(buffer_nist_key_h, (char **)&buffer_nist_key_b, &buffer_nist_key_len);

    // Convert frames that will be processed
    hex_conversion(buffer_OTAR_h, (char **)&buffer_OTAR_b, &buffer_OTAR_len);
    // Convert/Set input IV

    // Expect success on next valid IV && ARSN
    printf(KGRN "Checking  next valid IV && valid ARSN... should be able to receive it... \n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_OTAR_b, &buffer_OTAR_len, &tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    printf("\n");
    Crypto_Shutdown();
    free(buffer_nist_key_b);
    free(buffer_OTAR_b);
}

UTEST(EP_KEY_MGMT, ACTIVATE_141_142)
{
    remove("sa_save_file.bin");
    uint8_t *ptr_enc_frame = NULL;
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_0_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 29, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_0_Managed_Parameters);

    TCGvcidManagedParameters_t TC_1_Managed_Parameters = {0, 0x0003, 1, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 29, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_1_Managed_Parameters);

    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface   sa_if = get_sa_interface_inmemory();
    crypto_key_t *ekp   = NULL;
    status              = CRYPTO_LIB_SUCCESS;

    // NOTE: Added Transfer Frame header to the plaintext
    char *buffer_nist_key_h = "000102030405060708090A0B0C0D0E0F000102030405060708090A0B0C0D0E0F";
    char *buffer_nist_iv_h  = "b6ac8e4963f49207ffd6374b"; // The last valid IV that was seen by the SA
    char *buffer_ACTIVATE_h = "2003001e00ff000000001980d038000c197f0b00020004008d008e82ebe4fc";

    uint8_t *buffer_nist_iv_b, *buffer_nist_key_b, *buffer_ACTIVATE_b     = NULL;
    int      buffer_nist_iv_len, buffer_nist_key_len, buffer_ACTIVATE_len = 0;

    // Setup Processed Frame For Decryption
    TC_t tc_nist_processed_frame;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;

    // Deactivate SA 1
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;

    // Activate SA 0
    sa_if->sa_get_from_spi(0, &test_association);
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->ecs_len        = 1;
    test_association->ecs            = CRYPTO_CIPHER_NONE;
    test_association->shsnf_len      = 0;
    test_association->arsn_len       = 0;
    test_association->arsnw          = 5;
    test_association->iv_len         = 12;
    test_association->gvcid_blk.tfvn = 0;
    test_association->gvcid_blk.scid = 3;
    test_association->gvcid_blk.vcid = 0;

    // Insert key into keyring of SA 9
    hex_conversion(buffer_nist_key_h, (char **)&buffer_nist_key_b, &buffer_nist_key_len);
    ekp = key_if->get_key(test_association->ekid);
    memcpy(ekp->value, buffer_nist_key_b, buffer_nist_key_len);

    // Convert frames that will be processed
    hex_conversion(buffer_ACTIVATE_h, (char **)&buffer_ACTIVATE_b, &buffer_ACTIVATE_len);
    // Convert/Set input IV
    hex_conversion(buffer_nist_iv_h, (char **)&buffer_nist_iv_b, &buffer_nist_iv_len);
    memcpy(test_association->iv, buffer_nist_iv_b, buffer_nist_iv_len);

    // Expect success on next valid IV && ARSN
    printf(KGRN "Checking  next valid IV && valid ARSN... should be able to receive it... \n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_ACTIVATE_b, &buffer_ACTIVATE_len, &tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    printf("\n");
    Crypto_Shutdown();
    free(ptr_enc_frame);
    free(buffer_nist_iv_b);
    free(buffer_nist_key_b);
    free(buffer_ACTIVATE_b);
}

UTEST(EP_KEY_MGMT, DEACTIVATE_142)
{
    remove("sa_save_file.bin");
    uint8_t *ptr_enc_frame = NULL;
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_0_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 27, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_0_Managed_Parameters);

    TCGvcidManagedParameters_t TC_1_Managed_Parameters = {0, 0x0003, 1, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 27, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_1_Managed_Parameters);

    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface   sa_if = get_sa_interface_inmemory();
    crypto_key_t *ekp   = NULL;
    status              = CRYPTO_LIB_SUCCESS;

    // NOTE: Added Transfer Frame header to the plaintext
    char *buffer_nist_key_h   = "000102030405060708090A0B0C0D0E0F000102030405060708090A0B0C0D0E0F";
    char *buffer_nist_iv_h    = "b6ac8e4963f49207ffd6374b"; // The last valid IV that was seen by the SA
    char *buffer_DEACTIVATE_h = "2003001c00ff000000001980d039000a197f0b00030002008e1f6d21c4";

    uint8_t *buffer_nist_iv_b, *buffer_nist_key_b, *buffer_DEACTIVATE_b     = NULL;
    int      buffer_nist_iv_len, buffer_nist_key_len, buffer_DEACTIVATE_len = 0;

    // Setup Processed Frame For Decryption
    TC_t tc_nist_processed_frame;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;

    // Deactivate SA 1
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;

    // Activate SA 0
    sa_if->sa_get_from_spi(0, &test_association);
    test_association->sa_state = SA_OPERATIONAL;
    // test_association->ecs_len = 1;
    test_association->ecs            = CRYPTO_CIPHER_NONE;
    test_association->est            = 0;
    test_association->ast            = 0;
    test_association->iv_len         = 12;
    test_association->shsnf_len      = 0;
    test_association->arsn_len       = 0;
    test_association->arsnw          = 5;
    test_association->gvcid_blk.tfvn = 0;
    test_association->gvcid_blk.scid = 3;
    test_association->gvcid_blk.vcid = 0;

    // Insert key into keyring of SA 9
    hex_conversion(buffer_nist_key_h, (char **)&buffer_nist_key_b, &buffer_nist_key_len);
    ekp = key_if->get_key(142);
    memcpy(ekp->value, buffer_nist_key_b, buffer_nist_key_len);
    ekp->key_state = KEY_ACTIVE;

    // Convert frames that will be processed
    hex_conversion(buffer_DEACTIVATE_h, (char **)&buffer_DEACTIVATE_b, &buffer_DEACTIVATE_len);
    // Convert/Set input IV
    hex_conversion(buffer_nist_iv_h, (char **)&buffer_nist_iv_b, &buffer_nist_iv_len);
    memcpy(test_association->iv, buffer_nist_iv_b, buffer_nist_iv_len);

    // Expect success on next valid IV && ARSN
    printf(KGRN "Checking  next valid IV && valid ARSN... should be able to receive it... \n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_DEACTIVATE_b, &buffer_DEACTIVATE_len, &tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    printf("\n");
    Crypto_Shutdown();
    free(ptr_enc_frame);
    free(buffer_nist_iv_b);
    free(buffer_nist_key_b);
    free(buffer_DEACTIVATE_b);
}

UTEST(EP_KEY_MGMT, INVENTORY_132_134)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_0_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 31, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_0_Managed_Parameters);

    int status = CRYPTO_LIB_SUCCESS;
    status     = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    crypto_key_t *ekp = NULL;

    // NOTE: Added Transfer Frame header to the plaintext
    char *buffer_nist_key_h  = "000102030405060708090A0B0C0D0E0F000102030405060708090A0B0C0D0E0F";
    char *buffer_nist_iv_h   = "000000000000000000000000"; // The last valid IV that was seen by the SA
    char *buffer_INVENTORY_h = "2003001800ff00001980d03b000a197f0b0007002000840086";

    uint8_t *buffer_nist_iv_b, *buffer_nist_key_b, *buffer_INVENTORY_b     = NULL;
    int      buffer_nist_iv_len, buffer_nist_key_len, buffer_INVENTORY_len = 0;

    // Setup Processed Frame For Decryption
    TC_t tc_nist_processed_frame;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;

    // Deactivate SA 1
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;

    // Activate SA 0
    sa_if->sa_get_from_spi(0, &test_association);
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->ecs_len        = 1;
    test_association->ecs            = CRYPTO_CIPHER_NONE;
    test_association->est            = 0;
    test_association->ast            = 0;
    test_association->shsnf_len      = 0;
    test_association->arsn_len       = 0;
    test_association->arsnw          = 5;
    test_association->iv_len         = 12;
    test_association->gvcid_blk.tfvn = 0;
    test_association->gvcid_blk.scid = 3;
    test_association->gvcid_blk.vcid = 0;

    // Insert key into keyring of SA 9
    hex_conversion(buffer_nist_key_h, (char **)&buffer_nist_key_b, &buffer_nist_key_len);
    ekp = key_if->get_key(test_association->ekid);
    memcpy(ekp->value, buffer_nist_key_b, buffer_nist_key_len);
    // Convert frames that will be processed
    hex_conversion(buffer_INVENTORY_h, (char **)&buffer_INVENTORY_b, &buffer_INVENTORY_len);
    // Convert/Set input IV
    hex_conversion(buffer_nist_iv_h, (char **)&buffer_nist_iv_b, &buffer_nist_iv_len);
    memcpy(test_association->iv, buffer_nist_iv_b, buffer_nist_iv_len);
    // Expect success on next valid IV && ARSN
    printf(KGRN "Checking  next valid IV && valid ARSN... should be able to receive it... \n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_INVENTORY_b, &buffer_INVENTORY_len, &tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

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

    printf("\n");
    Crypto_Shutdown();
    free(buffer_nist_iv_b);
    free(buffer_nist_key_b);
    free(buffer_INVENTORY_b);
}

UTEST(EP_KEY_MGMT, VERIFY_132_134)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_0_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 61, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_0_Managed_Parameters);

    TCGvcidManagedParameters_t TC_1_Managed_Parameters = {0, 0x0003, 1, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 61, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_1_Managed_Parameters);

    int status = CRYPTO_LIB_SUCCESS;
    status     = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface   sa_if = get_sa_interface_inmemory();
    crypto_key_t *ekp   = NULL;

    // NOTE: Added Transfer Frame header to the plaintext
    char *buffer_nist_key_h = "000102030405060708090A0B0C0D0E0F000102030405060708090A0B0C0D0E0F";
    char *buffer_VERIFY_h   = "2003003c00ff00001980d03a002e197f0b00040140008471fc3ad5b1c36ad56bd5a5432315cdab008675c0"
                              "6302465bc6d5091a29957eebed35c00a6ed8";
    // TRUTH PDU
    char *buffer_TRUTH_RESPONSE_h =
        "0880D03A0068197F0B008402E00084000000000000000000000001D8EAA795AFFAA0E951BB6CF0116192E16B1977D6723E92E01123CCEF"
        "548E2885008600000000000000000000000275C47F30CA26E64AF30C19EBFFE0B314849133E138AC65BC2806E520A90C96A8";

    uint8_t *buffer_nist_key_b, *buffer_VERIFY_b, *buffer_TRUTH_RESPONSE_b     = NULL;
    int      buffer_nist_key_len, buffer_VERIFY_len, buffer_TRUTH_RESPONSE_len = 0;

    // Setup Processed Frame For Decryption
    TC_t tc_nist_processed_frame = {0};

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;

    // Deactivate SA 1
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;

    // Activate SA 0
    sa_if->sa_get_from_spi(0, &test_association);
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->ecs_len        = 0;
    test_association->ecs            = CRYPTO_CIPHER_NONE;
    test_association->est            = 0;
    test_association->ast            = 0;
    test_association->shsnf_len      = 0;
    test_association->arsn_len       = 0;
    test_association->arsnw_len      = 1;
    test_association->arsnw          = 5;
    test_association->shivf_len      = 0;
    test_association->iv_len         = 0;
    test_association->gvcid_blk.tfvn = 0;
    test_association->gvcid_blk.scid = 3;
    test_association->gvcid_blk.vcid = 0;

    // Insert key into keyring of SA 9
    hex_conversion(buffer_nist_key_h, (char **)&buffer_nist_key_b, &buffer_nist_key_len);
    ekp = key_if->get_key(test_association->ekid);
    memcpy(ekp->value, buffer_nist_key_b, buffer_nist_key_len);

    // Convert frames that will be processed
    hex_conversion(buffer_VERIFY_h, (char **)&buffer_VERIFY_b, &buffer_VERIFY_len);

    hex_conversion(buffer_TRUTH_RESPONSE_h, (char **)&buffer_TRUTH_RESPONSE_b, &buffer_TRUTH_RESPONSE_len);

    // Expect success on next valid IV && ARSN
    printf(KGRN "Checking next valid IV && valid ARSN... should be able to receive it... \n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_VERIFY_b, &buffer_VERIFY_len, &tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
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

    // Let's compare everything. All should match
    for (int i = 0; i < reply_length; i++)
    {
        ASSERT_EQ(buffer_TRUTH_RESPONSE_b[i], sdls_ep_reply_local[i]);
        ASSERT_EQ(buffer_TRUTH_RESPONSE_b[i], sdls_ep_reply[i]);
    }

    Crypto_Shutdown();
    free(buffer_nist_key_b);
    free(buffer_VERIFY_b);
    free(buffer_TRUTH_RESPONSE_b);
}

/*
** Test that an OTAR attempt with non-active Master Key will bubble up to a top-level error.
*/
UTEST(EP_KEY_MGMT, OTAR_0_140_142_MK_NOT_ACTIVE)
{
    remove("sa_save_file.bin");
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_0_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 159, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_0_Managed_Parameters);

    TCGvcidManagedParameters_t TC_1_Managed_Parameters = {0, 0x0003, 1, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 159, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_1_Managed_Parameters);

    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface sa_if = get_sa_interface_inmemory();
    // crypto_key_t* ekp = NULL;
    status = CRYPTO_LIB_SUCCESS;

    // NOTE: Added Transfer Frame header to the plaintext
    char *buffer_nist_key_h = "000102030405060708090A0B0C0D0E0F000102030405060708090A0B0C0D0E0F";
    // char* buffer_nist_iv_h = "b6ac8e4963f49207ffd6374b"; // The last valid IV that was seen by the SA
    char *buffer_OTAR_h =
        "2003009c00ff00001980d0350090197f0b00010440007F344892bbc54f5395297d4c37172f"
        "2a3c46f6a81c1349e9e26ac80985d8bbd55a5814c662e49fba52f99ba09558cd21cf268b8e50b2184137e80f76122034c580464e2f06d2"
        "659a50508bdfe9e9a55990ba4148af89"
        "6d8a6eebe8b5d2258685d4ce217a20174fdd4f0efac62758c51b04e55710a47209c923b641d19a39001f9e986366f5ffd9";
    //                    |2003009e00| = Primary Header
    //                              |ff| = Ext. Procs
    //                                |0000| = SPI
    //                                    |0000| = ARSN
    //                                        |1980| = CryptoLib App ID
    //                                            |d037| = seq, pktid
    //                                                |008c| = pkt_length
    //                                                    |197f| = pusv, ack, st
    //                                                        |0b| = sst, sid, spare
    //                                                          |01| = PDU Tag
    //                                                              |0450| = PDU Length
    //                                                                  |007F| = Master Key ID - Valid id, invalid that
    //                                                                  it isn't set up in the keyring!
    //                                                                      |344892bbc54f5395297d4c37| = IV
    //                                                                                              |172f| = Encrypted
    //                                                                                              Key ID
    //                                                                                                  |2a3c46f6a81c1349e9e26ac80985d8bbd55a5814c662e49fba52f99ba09558cd|
    //                                                                                                  = Encrypted Key
    //                                                                                                                                                                  |21cf| = Encrypted Key ID
    //                                                                                                                                                                      |268b8e50b2184137e80f76122034c580464e2f06d2659a50508bdfe9e9a55990| = Encrypted Key
    //                                                                                                                                                                                                                                      |ba41| = EKID
    //                                                                                                                                                                                                                                          |48af896d8a6eebe8b5d2258685d4ce217a20174fdd4f0efac62758c51b04e557| = EK
    //                                                                                                                                                                                                                                                                                                          |10a47209c923b641d19a39001f9e9861| = MAC
    //                                                                                                                                                                                                                                                                                                                                          |66f5ffd95555| = Trailer or Padding???

    uint8_t *buffer_nist_key_b, *buffer_OTAR_b    = NULL;
    int      buffer_nist_key_len, buffer_OTAR_len = 0;

    // Setup Processed Frame For Decryption
    TC_t tc_nist_processed_frame;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;

    // Activate SA 0
    sa_if->sa_get_from_spi(0, &test_association);
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->ecs_len        = 1;
    test_association->ecs            = CRYPTO_CIPHER_NONE;
    test_association->est            = 0;
    test_association->ast            = 0;
    test_association->iv_len         = 0;
    test_association->shivf_len      = 0;
    test_association->gvcid_blk.tfvn = 0;
    test_association->gvcid_blk.scid = 3;
    test_association->gvcid_blk.vcid = 0;
    // Insert key into keyring of SA 9
    hex_conversion(buffer_nist_key_h, (char **)&buffer_nist_key_b, &buffer_nist_key_len);
    // ekp = key_if->get_key(test_association->ekid);
    // memcpy(ekp->value, buffer_nist_key_b, buffer_nist_key_len);

    // Convert frames that will be processed
    hex_conversion(buffer_OTAR_h, (char **)&buffer_OTAR_b, &buffer_OTAR_len);
    // Convert/Set input IV
    // hex_conversion(buffer_nist_iv_h, (char**) &buffer_nist_iv_b, &buffer_nist_iv_len);
    // memcpy(test_association->iv, buffer_nist_iv_b, buffer_nist_iv_len);

    // Expect success on next valid IV && ARSN
    printf(KGRN "Checking next valid IV && valid ARSN... should be able to receive it... \n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_OTAR_b, &buffer_OTAR_len, &tc_nist_processed_frame);
    // Not sure where it'll fail yet, but shouldn't be a success
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_STATE_INVALID, status);
    printf("\n");
    Crypto_Shutdown();
    // free(buffer_nist_iv_b);
    free(buffer_nist_key_b);
    free(buffer_OTAR_b);
}

/*
** Test that a fail OTAR key decryption will bubble up to a top-level error.
*/
UTEST(EP_KEY_MGMT, OTAR_0_140_142_BAD_DECRYPT)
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
    TCGvcidManagedParameters_t TC_0_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 159, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_0_Managed_Parameters);

    // Crypto_Config_Add_Gvcid_Managed_Parameter(0, 0x0003, 1, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, TC_OCF_NA, 1024,
    // AOS_NO_FHEC, AOS_NO_IZ, 0);
    TCGvcidManagedParameters_t TC_1_Managed_Parameters = {0, 0x0003, 1, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 159, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_1_Managed_Parameters);

    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface   sa_if = get_sa_interface_inmemory();
    crypto_key_t *ekp   = NULL;
    status              = CRYPTO_LIB_SUCCESS;

    // NOTE: Added Transfer Frame header to the plaintext
    char *buffer_nist_key_h = "000102030405060708090A0B0C0D0E0F000102030405060708090A0B0C0D0E0F";
    // char* buffer_nist_iv_h = "b6ac8e4963f49207ffd6374b"; // The last valid IV that was seen by the SA
    char *buffer_OTAR_h =
        "2003009c00ff00001980d035008c197f0b00010440007F344892bbc54f5395297d4c37172f2a3c46f6a81c1349e9e26ac80985d8bb"
        "d55a5814c662e49fba52f99ba09558cd21cf268b8e50b2184137e80f76122034c580464e2f06d2659a50508bdfe9e9a55990ba4148af89"
        "6d8a6eebe8b5d2258685d4ce217a20174fdd4f0efac62758c51b04e55710a47209c923b641d19a39001f9e986366f5ffd9";
    //                    |2003009e00| = Primary Header
    //                              |ff| = Ext. Procs
    //                                |0000| = SPI
    //                                    |0000| = ARSN  -- DO NOT DELETE!
    //                                        |1980| = CryptoLib App ID
    //                                            |d037| = seq, pktid
    //                                                |008c| = pkt_length
    //                                                    |197f| = pusv, ack, st
    //                                                        |0b| = sst, sid, spare
    //                                                          |0001| = PDU Tag
    //                                                              |0084| = PDU Length
    //                                                                  |007F| = Master Key ID - Valid id, invalid that
    //                                                                  it isn't set up in the keyring!
    //                                                                      |344892bbc54f5395297d4c37| = IV
    //                                                                                              |172f| = Encrypted
    //                                                                                              Key ID
    //                                                                                                  |2a3c46f6a81c1349e9e26ac80985d8bbd55a5814c662e49fba52f99ba09558cd|
    //                                                                                                  = Encrypted Key
    //                                                                                                                                                                  |21cf| = Encrypted Key ID
    //                                                                                                                                                                      |268b8e50b2184137e80f76122034c580464e2f06d2659a50508bdfe9e9a55990| = Encrypted Key
    //                                                                                                                                                                                                                                      |ba41| = EKID
    //                                                                                                                                                                                                                                          |48af896d8a6eebe8b5d2258685d4ce217a20174fdd4f0efac62758c51b04e557| = EK
    //                                                                                                                                                                                                                                                                                                          |10a47209c923b641d19a39001f9e9861| = MAC
    //                                                                                                                                                                                                                                                                                                                                          |66f5ffd95555| = Trailer or Padding???

    uint8_t *buffer_nist_key_b, *buffer_OTAR_b    = NULL;
    int      buffer_nist_key_len, buffer_OTAR_len = 0;

    // Setup Processed Frame For Decryption
    TC_t tc_nist_processed_frame;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;

    // Activate SA 0
    sa_if->sa_get_from_spi(0, &test_association);
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->ecs_len        = 1;
    test_association->ecs            = CRYPTO_CIPHER_NONE;
    test_association->est            = 0;
    test_association->ast            = 0;
    test_association->iv_len         = 0;
    test_association->shivf_len      = 0;
    test_association->ekid           = 127;
    test_association->gvcid_blk.tfvn = 0;
    test_association->gvcid_blk.scid = 3;
    test_association->gvcid_blk.vcid = 0;

    // Insert key into keyring of SA 9
    hex_conversion(buffer_nist_key_h, (char **)&buffer_nist_key_b, &buffer_nist_key_len);
    ekp            = key_if->get_key(test_association->ekid);
    ekp->key_state = KEY_ACTIVE;
    // memcpy(ekp->value, buffer_nist_key_b, buffer_nist_key_len);

    // Convert frames that will be processed
    hex_conversion(buffer_OTAR_h, (char **)&buffer_OTAR_b, &buffer_OTAR_len);
    // Convert/Set input IV
    // hex_conversion(buffer_nist_iv_h, (char**) &buffer_nist_iv_b, &buffer_nist_iv_len);
    // memcpy(test_association->iv, buffer_nist_iv_b, buffer_nist_iv_len);

    // Expect success on next valid IV && ARSN
    printf(KGRN "Checking next valid IV && valid ARSN... should be able to receive it... \n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_OTAR_b, &buffer_OTAR_len, &tc_nist_processed_frame);
    // Not sure where it'll fail yet, but shouldn't be a success
    ASSERT_EQ(CRYPTO_LIB_ERR_LIBGCRYPT_ERROR, status);
    printf("\n");
    Crypto_Shutdown();
    // free(buffer_nist_iv_b);
    free(buffer_nist_key_b);
    free(buffer_OTAR_b);
}

UTEST(EP_KEY_MGMT, DEACTIVATE_142_NO_PUS)
{
    remove("sa_save_file.bin");
    uint8_t *ptr_enc_frame = NULL;
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_NO_PUS_HDR, TC_IGNORE_ANTI_REPLAY_TRUE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_FALSE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_0_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 23, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_0_Managed_Parameters);

    TCGvcidManagedParameters_t TC_1_Managed_Parameters = {0, 0x0003, 1, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 23, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_1_Managed_Parameters);

    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface   sa_if = get_sa_interface_inmemory();
    crypto_key_t *ekp   = NULL;
    status              = CRYPTO_LIB_SUCCESS;

    // NOTE: Added Transfer Frame header to the plaintext
    char *buffer_nist_key_h   = "000102030405060708090A0B0C0D0E0F000102030405060708090A0B0C0D0E0F";
    char *buffer_nist_iv_h    = "b6ac8e4963f49207ffd6374b"; // The last valid IV that was seen by the SA
    char *buffer_DEACTIVATE_h = "2003001600ff00001980d039000a030010008e1f6d21c4";

    uint8_t *buffer_nist_iv_b, *buffer_nist_key_b, *buffer_DEACTIVATE_b     = NULL;
    int      buffer_nist_iv_len, buffer_nist_key_len, buffer_DEACTIVATE_len = 0;

    // Setup Processed Frame For Decryption
    TC_t tc_nist_processed_frame;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;

    // Deactivate SA 1
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;

    // Activate SA 0
    sa_if->sa_get_from_spi(0, &test_association);
    test_association->sa_state = SA_OPERATIONAL;
    // test_association->ecs_len = 1;
    test_association->ecs            = CRYPTO_CIPHER_NONE;
    test_association->est            = 0;
    test_association->ast            = 0;
    test_association->iv_len         = 12;
    test_association->shsnf_len      = 0;
    test_association->arsn_len       = 0;
    test_association->arsnw          = 5;
    test_association->gvcid_blk.tfvn = 0;
    test_association->gvcid_blk.scid = 3;
    test_association->gvcid_blk.vcid = 0;

    // Insert key into keyring of SA 9
    hex_conversion(buffer_nist_key_h, (char **)&buffer_nist_key_b, &buffer_nist_key_len);
    ekp = key_if->get_key(142);
    memcpy(ekp->value, buffer_nist_key_b, buffer_nist_key_len);
    ekp->key_state = KEY_ACTIVE;

    // Convert frames that will be processed
    hex_conversion(buffer_DEACTIVATE_h, (char **)&buffer_DEACTIVATE_b, &buffer_DEACTIVATE_len);
    // Convert/Set input IV
    hex_conversion(buffer_nist_iv_h, (char **)&buffer_nist_iv_b, &buffer_nist_iv_len);
    memcpy(test_association->iv, buffer_nist_iv_b, buffer_nist_iv_len);

    // Expect success on next valid IV && ARSN
    printf(KGRN "Checking  next valid IV && valid ARSN... should be able to receive it... \n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_DEACTIVATE_b, &buffer_DEACTIVATE_len, &tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    printf("\n");
    Crypto_Shutdown();
    free(ptr_enc_frame);
    free(buffer_nist_iv_b);
    free(buffer_nist_key_b);
    free(buffer_DEACTIVATE_b);
}

/*
** Tests for overrun of the TLV field which could cause a segmentation fault
*/
UTEST(EP_KEY_MGMT, DEACTIVATE_142_NO_PUS_BAD_TLV)
{
    remove("sa_save_file.bin");
    uint8_t *ptr_enc_frame = NULL;
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_0_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 23, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_0_Managed_Parameters);

    TCGvcidManagedParameters_t TC_1_Managed_Parameters = {0, 0x0003, 1, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 23, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_1_Managed_Parameters);

    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface   sa_if = get_sa_interface_inmemory();
    crypto_key_t *ekp   = NULL;
    status              = CRYPTO_LIB_SUCCESS;

    // NOTE: Added Transfer Frame header to the plaintext
    char *buffer_nist_key_h   = "000102030405060708090A0B0C0D0E0F000102030405060708090A0B0C0D0E0F";
    char *buffer_nist_iv_h    = "b6ac8e4963f49207ffd6374b"; // The last valid IV that was seen by the SA
    char *buffer_DEACTIVATE_h = "2003001600ff00001980d039FFFF030002008e1f6d21c4";

    uint8_t *buffer_nist_iv_b, *buffer_nist_key_b, *buffer_DEACTIVATE_b     = NULL;
    int      buffer_nist_iv_len, buffer_nist_key_len, buffer_DEACTIVATE_len = 0;

    // Setup Processed Frame For Decryption
    TC_t tc_nist_processed_frame;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;

    // Deactivate SA 1
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;

    // Activate SA 0
    sa_if->sa_get_from_spi(0, &test_association);
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->ecs            = CRYPTO_CIPHER_NONE;
    test_association->est            = 0;
    test_association->ast            = 0;
    test_association->iv_len         = 12;
    test_association->shsnf_len      = 0;
    test_association->arsn_len       = 0;
    test_association->arsnw          = 5;
    test_association->gvcid_blk.tfvn = 0;
    test_association->gvcid_blk.scid = 3;
    test_association->gvcid_blk.vcid = 0;

    // Insert key into keyring of SA 9
    hex_conversion(buffer_nist_key_h, (char **)&buffer_nist_key_b, &buffer_nist_key_len);
    ekp = key_if->get_key(142);
    memcpy(ekp->value, buffer_nist_key_b, buffer_nist_key_len);
    ekp->key_state = KEY_ACTIVE;

    // Convert frames that will be processed
    hex_conversion(buffer_DEACTIVATE_h, (char **)&buffer_DEACTIVATE_b, &buffer_DEACTIVATE_len);
    // Convert/Set input IV
    hex_conversion(buffer_nist_iv_h, (char **)&buffer_nist_iv_b, &buffer_nist_iv_len);
    memcpy(test_association->iv, buffer_nist_iv_b, buffer_nist_iv_len);

    // Expect success on next valid IV && ARSN
    printf(KGRN "Checking  next valid IV && valid ARSN... should be able to receive it... \n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_DEACTIVATE_b, &buffer_DEACTIVATE_len, &tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_BAD_TLV_LENGTH, status);

    printf("\n");
    Crypto_Shutdown();
    free(ptr_enc_frame);
    free(buffer_nist_iv_b);
    free(buffer_nist_key_b);
    free(buffer_DEACTIVATE_b);
}

UTEST(EP_KEY_MGMT, DEACTIVATE_142_PUS_BAD_TLV)
{
    remove("sa_save_file.bin");
    uint8_t *ptr_enc_frame = NULL;
    // Setup & Initialize CryptoLib
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_0_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 27, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_0_Managed_Parameters);

    TCGvcidManagedParameters_t TC_1_Managed_Parameters = {0, 0x0003, 1, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 27, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_1_Managed_Parameters);

    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface   sa_if = get_sa_interface_inmemory();
    crypto_key_t *ekp   = NULL;
    status              = CRYPTO_LIB_SUCCESS;

    // NOTE: Added Transfer Frame header to the plaintext
    char *buffer_nist_key_h   = "000102030405060708090A0B0C0D0E0F000102030405060708090A0B0C0D0E0F";
    char *buffer_nist_iv_h    = "b6ac8e4963f49207ffd6374b"; // The last valid IV that was seen by the SA
    char *buffer_DEACTIVATE_h = "2003001a00ff00001980d039FFFF197f0b00030002008e1f6d21c4";

    uint8_t *buffer_nist_iv_b, *buffer_nist_key_b, *buffer_DEACTIVATE_b     = NULL;
    int      buffer_nist_iv_len, buffer_nist_key_len, buffer_DEACTIVATE_len = 0;

    // Setup Processed Frame For Decryption
    TC_t tc_nist_processed_frame;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;

    // Deactivate SA 1
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;

    // Activate SA 0
    sa_if->sa_get_from_spi(0, &test_association);
    test_association->sa_state = SA_OPERATIONAL;
    // test_association->ecs_len = 1;
    test_association->ecs            = CRYPTO_CIPHER_NONE;
    test_association->est            = 0;
    test_association->ast            = 0;
    test_association->iv_len         = 12;
    test_association->shsnf_len      = 0;
    test_association->arsn_len       = 0;
    test_association->arsnw          = 5;
    test_association->gvcid_blk.tfvn = 0;
    test_association->gvcid_blk.scid = 3;
    test_association->gvcid_blk.vcid = 0;

    // Insert key into keyring of SA 9
    hex_conversion(buffer_nist_key_h, (char **)&buffer_nist_key_b, &buffer_nist_key_len);
    ekp = key_if->get_key(142);
    memcpy(ekp->value, buffer_nist_key_b, buffer_nist_key_len);
    ekp->key_state = KEY_ACTIVE;

    // Convert frames that will be processed
    hex_conversion(buffer_DEACTIVATE_h, (char **)&buffer_DEACTIVATE_b, &buffer_DEACTIVATE_len);
    // Convert/Set input IV
    hex_conversion(buffer_nist_iv_h, (char **)&buffer_nist_iv_b, &buffer_nist_iv_len);
    memcpy(test_association->iv, buffer_nist_iv_b, buffer_nist_iv_len);

    // Expect success on next valid IV && ARSN
    printf(KGRN "Checking  next valid IV && valid ARSN... should be able to receive it... \n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_DEACTIVATE_b, &buffer_DEACTIVATE_len, &tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_BAD_TLV_LENGTH, status);

    printf("\n");
    Crypto_Shutdown();
    free(ptr_enc_frame);
    free(buffer_nist_iv_b);
    free(buffer_nist_key_b);
    free(buffer_DEACTIVATE_b);
}

/*
** Test EP PDU TLV Values
*/
UTEST(EP_KEY_MGMT, TLV_KEY_DEACTIVATE_TESTS)
{
    remove("sa_save_file.bin");
    uint8_t *ptr_enc_frame = NULL;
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

    Crypto_Init();
    SaInterface   sa_if  = get_sa_interface_inmemory();
    crypto_key_t *ekp    = NULL;
    int           status = CRYPTO_LIB_SUCCESS;

    // These assume a max TLV of 494 as defined by TLV_DATA_SIZE
    //                             2003001c00ff000000001880d039FFFF197f0b00030002008e1f6d21c4555555555555
    //                                                             197f0b00 - pus
    //                                                                     03 - tag
    //                                                                       0002 - length
    //                                                                           008e - value

    char *buffer_TLV_OVERRUN_h =
        "200303FF00ff00001980d039100F197f0b00031F58ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"
        "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"
        "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"
        "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"
        "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"
        "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"
        "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"
        "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"
        "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"
        "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"
        "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"
        "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"
        "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"
        "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"
        "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"
        "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"
        "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"
        "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"
        "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"; // 0x1f58 = 8024 bits = 1003 bytes which
                                                                                // is > 995 max spec size
    char *buffer_TLV_ONE_KEY_h = "2003001600ff00001980d0390009197f0b00030010008e"; // 0010 = 16
    char *buffer_TLV_MAX_h = "2003003400ff00001980d0390026197f0b000301000080008100820083008400850086008700880089008a008"
                             "b008c008d008e008f";                                              // 0100 = 256
    char *buffer_TLV_MAX_BAD_LEN_h = "2003001a00ff00001980d03901EE197f0b00030100008000810082"; // 01EE = 494
    char *buffer_TLV_TEN_KEYS_h =
        "2003002800ff00001980d039001A197f0b000300A00080008100820083008400850086008700880089"; // 00A0 = 160
    char *buffer_TLV_ONE_BIT_LEN_h = "2003001500ff00001980d0390007197f0b0003000100";          // 0001 = 1
    char *buffer_TLV_ZERO_h        = "2003001400ff00001980d0390006197f0b00030000";            // 0000 = 0

    uint8_t *buffer_TLV_OVERRUN_b, *buffer_TLV_ONE_KEY_b, *buffer_TLV_MAX_b, *buffer_TLV_MAX_BAD_LEN_b,
        *buffer_TLV_TEN_KEYS_b, *buffer_TLV_ONE_BIT_LEN_b, *buffer_TLV_ZERO_b = NULL;
    int buffer_TLV_OVERRUN_len, buffer_TLV_MAX_MINUS_len, buffer_TLV_MAX_len, buffer_TLV_MAX_BAD_LEN_len,
        buffer_TLV_MAX_PLUS_len, buffer_TLV_ONE_len, buffer_TLV_ZERO_len = 0;

    // Setup Processed Frame For Decryption
    TC_t tc_nist_processed_frame;

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;

    // Deactivate SA 1
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;

    // Activate SA 0
    sa_if->sa_get_from_spi(0, &test_association);
    test_association->sa_state = SA_OPERATIONAL;
    // test_association->ecs_len = 1;
    test_association->ecs            = CRYPTO_CIPHER_NONE;
    test_association->est            = 0;
    test_association->ast            = 0;
    test_association->gvcid_blk.tfvn = 0;
    test_association->gvcid_blk.scid = 3;
    test_association->gvcid_blk.vcid = 0;

    // set all keys to active
    for (int x = 128; x <= 143; x++)
    {
        ekp            = key_if->get_key(x);
        ekp->key_state = KEY_ACTIVE;
    }

    // Convert frames that will be processed
    hex_conversion(buffer_TLV_OVERRUN_h, (char **)&buffer_TLV_OVERRUN_b, &buffer_TLV_OVERRUN_len);
    hex_conversion(buffer_TLV_ONE_KEY_h, (char **)&buffer_TLV_ONE_KEY_b, &buffer_TLV_MAX_MINUS_len);
    hex_conversion(buffer_TLV_MAX_h, (char **)&buffer_TLV_MAX_b, &buffer_TLV_MAX_len);
    hex_conversion(buffer_TLV_MAX_BAD_LEN_h, (char **)&buffer_TLV_MAX_BAD_LEN_b, &buffer_TLV_MAX_BAD_LEN_len);
    hex_conversion(buffer_TLV_TEN_KEYS_h, (char **)&buffer_TLV_TEN_KEYS_b, &buffer_TLV_MAX_PLUS_len);
    hex_conversion(buffer_TLV_ZERO_h, (char **)&buffer_TLV_ZERO_b, &buffer_TLV_ZERO_len);
    hex_conversion(buffer_TLV_ONE_BIT_LEN_h, (char **)&buffer_TLV_ONE_BIT_LEN_b, &buffer_TLV_ONE_len);

    printf(KGRN "Checking for TLV overrun, should fail... \n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_TLV_OVERRUN_b, &buffer_TLV_OVERRUN_len, &tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_BAD_TLV_LENGTH, status);

    printf(KGRN "Checking for 1 key (16 bits), should pass... \n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_TLV_ONE_KEY_b, &buffer_TLV_MAX_MINUS_len, &tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    // set all keys to active
    for (int x = 128; x <= 143; x++)
    {
        ekp            = key_if->get_key(x);
        ekp->key_state = KEY_ACTIVE;
    }

    printf(KGRN "Checking for 16 keys (494 bits), should pass... \n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_TLV_MAX_b, &buffer_TLV_MAX_len, &tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    // set all keys to active
    for (int x = 128; x <= 137; x++)
    {
        ekp            = key_if->get_key(x);
        ekp->key_state = KEY_ACTIVE;
    }

    printf(KGRN "Checking for 10 keys (160 bits), should pass... \n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_TLV_TEN_KEYS_b, &buffer_TLV_MAX_PLUS_len, &tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    printf(KGRN "Checking for 3 keys with bad pdu len (512 bits), should fail... \n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_TLV_MAX_BAD_LEN_b, &buffer_TLV_MAX_BAD_LEN_len, &tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_BAD_TLV_LENGTH, status);

    printf(KGRN "Checking for TLV length of 1 bit, should FAIL... \n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_TLV_ONE_BIT_LEN_b, &buffer_TLV_ONE_len, &tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_BAD_TLV_LENGTH, status);

    printf(KGRN "Checking for TLV length of 0 bits, should pass... \n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_TLV_ZERO_b, &buffer_TLV_ZERO_len, &tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);

    printf("\n");
    Crypto_Shutdown();
    free(ptr_enc_frame);
    free(buffer_TLV_ONE_KEY_b);
    free(buffer_TLV_MAX_b);
    free(buffer_TLV_MAX_BAD_LEN_b);
    free(buffer_TLV_TEN_KEYS_b);
    free(buffer_TLV_ONE_BIT_LEN_b);
    free(buffer_TLV_ZERO_b);
    free(buffer_TLV_OVERRUN_b);
}

UTEST(EP_KEY_MGMT, TLV_KEY_VERIFY_TESTS)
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

    int status = CRYPTO_LIB_SUCCESS;
    status     = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface   sa_if = get_sa_interface_inmemory();
    crypto_key_t *ekp   = NULL;

    // NOTE: Added Transfer Frame header to the plaintext
    char *buffer_nist_key_h = "000102030405060708090A0B0C0D0E0F000102030405060708090A0B0C0D0E0F";
    //  Tf Pri Header (5 bytes)
    char *buffer_VERIFY_h = "200300DA00"
                            //  Segment Header (1 byte)
                            "ff"
                            // Spi
                            "0000"
                            //  // Arsn
                            //     "0000"
                            //  Spp Header (6 bytes)
                            "1980d03a00ca"
                            //  ? Pus Header ? (4 bytes)
                            "197f0b00"
                            //  Pdu Header (3 bytes)
                            "040630"
                            //  2x Key Verify per lines
                            "008071fc3ad5b1c36ad56bd5a5432315cdab008171fc3ad5b1c36ad56bd5a5432315cdab"
                            "008271fc3ad5b1c36ad56bd5a5432315cdab008371fc3ad5b1c36ad56bd5a5432315cdab"
                            "008471fc3ad5b1c36ad56bd5a5432315cdab008571fc3ad5b1c36ad56bd5a5432315cdab"
                            "008671fc3ad5b1c36ad56bd5a5432315cdab008771fc3ad5b1c36ad56bd5a5432315cdab"
                            "008871fc3ad5b1c36ad56bd5a5432315cdab000471fc3ad5b1c36ad56bd5a5432315cdab"
                            //  1x Key Verify
                            "000971fc3ad5b1c36ad56bd5a5432315cdab";
    // TRUTH PDU
    char *buffer_TRUTH_RESPONSE_h = "0880D03A0206197F0B00840FD000800000000000000000000000017359FCF378204BCED13B4EE9CEB3"
                                    "E50117F651040DDE44BAB565420A9F9903930081"
                                    "000000000000000000000002C59CBBDDBE2CE97DF86F0526F1894DE590DEB467B6BD3265F22C01B162"
                                    "AB22820082000000000000000000000003367BBE"
                                    "86E9617F088E4CA30587E5EA03740C1CA01D76204C1459F060101D9939008300000000000000000000"
                                    "00049A20A10557932C2E7BB81F58AB68BBF88A56"
                                    "EAC6DF40B39D408408A5AF3C2A8C008400000000000000000000000545047BE75FD08EDD748D21EA3D"
                                    "0A8D773ED1787BDCF4891C5E17607013AA636D00"
                                    "850000000000000000000000064090A8ABEA00D6E5D177C9A1BED2EC169DF4973A3689F27C173DA6A7"
                                    "0813E71000860000000000000000000000071825"
                                    "0F4D24C187DB4B79C546530D3C9EBFD9AE8C8308AB0DDE90B115715B5D4F0087000000000000000000"
                                    "0000080AA17E230D01EB41B9B8365713111B879A"
                                    "AE1756BE6C8B0B4722A3F29CCBCD560088000000000000000000000009EC61B575DF58107D35D09511"
                                    "43C28B1FC0C20C25B1C828C623E8F13FFD9C8B68"
                                    "000400000000000000000000000AA5440D1744A20486D826B879182DE4D4AA2613E7C81897B5B8200A"
                                    "3CA5F8BF0A000900000000000000000000000BF6"
                                    "057F21BB12079044702D4EED7B30D96C12CBE6E045C213291BBD473DA3FC7A";

    //  Tf Pri Header (5 bytes)
    char *buffer_TLV_SHORT_h = "200300Da00"
                               //  Segment Header (1 byte)
                               "ff"
                               // Spi
                               "0000"
                               //  Spp Header (6 bytes)
                               "1980d03a00"
                               //  ? Pus Header ? (4 bytes)
                               "197f0b00"
                               //  Pdu Header (3 bytes)
                               "040620" // TOO SHORT! to fit in the outer Space Pkt
                                        //  2x Key Verify per lines
                               "008071fc3ad5b1c36ad56bd5a5432315cdab008171fc3ad5b1c36ad56bd5a5432315cdab"
                               "008271fc3ad5b1c36ad56bd5a5432315cdab008371fc3ad5b1c36ad56bd5a5432315cdab"
                               "008471fc3ad5b1c36ad56bd5a5432315cdab008571fc3ad5b1c36ad56bd5a5432315cdab"
                               "008671fc3ad5b1c36ad56bd5a5432315cdab008771fc3ad5b1c36ad56bd5a5432315cdab"
                               "008871fc3ad5b1c36ad56bd5a5432315cdab000471fc3ad5b1c36ad56bd5a5432315cdab"
                               //  1x Key Verify
                               "000971fc3ad5b1c36ad56bd5a5432315cdab";

    //  Tf Pri Header (5 bytes)
    char *buffer_TLV_LONG_h = "200300Da00"
                              //  Segment Header (1 byte)
                              "ff"
                              // Spi
                              "0000"
                              //  Spp Header (6 bytes)
                              "1980d03a00ca"
                              //  ? Pus Header ? (4 bytes)
                              "197f0b00"
                              //  Pdu Header (3 bytes)
                              "040650" // TOO LONG to fit in the the outer Space Pkt!
                                       //  2x Key Verify per lines
                              "008071fc3ad5b1c36ad56bd5a5432315cdab008171fc3ad5b1c36ad56bd5a5432315cdab"
                              "008271fc3ad5b1c36ad56bd5a5432315cdab008371fc3ad5b1c36ad56bd5a5432315cdab"
                              "008471fc3ad5b1c36ad56bd5a5432315cdab008571fc3ad5b1c36ad56bd5a5432315cdab"
                              "008671fc3ad5b1c36ad56bd5a5432315cdab008771fc3ad5b1c36ad56bd5a5432315cdab"
                              "008871fc3ad5b1c36ad56bd5a5432315cdab000471fc3ad5b1c36ad56bd5a5432315cdab"
                              //  1x Key Verify
                              "000971fc3ad5b1c36ad56bd5a5432315cdab";

    uint8_t *buffer_nist_key_b, *buffer_VERIFY_b, *buffer_TRUTH_RESPONSE_b, *buffer_TLV_SHORT_b,
        *buffer_TLV_LONG_b = NULL;
    int buffer_nist_key_len, buffer_VERIFY_len, buffer_TLV_SHORT_len, buffer_TLV_LONG_len,
        buffer_TRUTH_RESPONSE_len = 0;

    // Setup Processed Frame For Decryption
    TC_t tc_nist_processed_frame = {0};

    // Expose/setup SAs for testing
    SecurityAssociation_t *test_association;

    // Deactivate SA 1
    sa_if->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;

    // Activate SA 0
    sa_if->sa_get_from_spi(0, &test_association);
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->ecs_len        = 0;
    test_association->ecs            = CRYPTO_CIPHER_NONE;
    test_association->est            = 0;
    test_association->ast            = 0;
    test_association->shivf_len      = 0;
    test_association->iv_len         = 0;
    test_association->gvcid_blk.tfvn = 0;
    test_association->gvcid_blk.scid = 3;
    test_association->gvcid_blk.vcid = 0;

    // Insert key into keyring of SA 9
    hex_conversion(buffer_nist_key_h, (char **)&buffer_nist_key_b, &buffer_nist_key_len);
    ekp = key_if->get_key(test_association->ekid);
    memcpy(ekp->value, buffer_nist_key_b, buffer_nist_key_len);

    // Convert valid frames that will be processed
    hex_conversion(buffer_VERIFY_h, (char **)&buffer_VERIFY_b, &buffer_VERIFY_len);
    hex_conversion(buffer_TRUTH_RESPONSE_h, (char **)&buffer_TRUTH_RESPONSE_b, &buffer_TRUTH_RESPONSE_len);

    // Convert error cases that will attempt to process
    hex_conversion(buffer_TLV_LONG_h, (char **)&buffer_TLV_LONG_b, &buffer_TLV_LONG_len);
    hex_conversion(buffer_TLV_SHORT_h, (char **)&buffer_TLV_SHORT_b, &buffer_TLV_SHORT_len);

    // Expect success on next valid IV && ARSN
    printf(KYEL "\n*Expecting success....\n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_VERIFY_b, &buffer_VERIFY_len, &tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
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

    // Let's compare everything. All should match
    for (int i = 0; i < reply_length; i++)
    {
        ASSERT_EQ(buffer_TRUTH_RESPONSE_b[i], sdls_ep_reply_local[i]);
        ASSERT_EQ(buffer_TRUTH_RESPONSE_b[i], sdls_ep_reply[i]);
    }

    // Expect ERRORS on these cases
    printf(KYEL "\n*Testing TLV Too Long....\n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_TLV_LONG_b, &buffer_TLV_LONG_len, &tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_BAD_TLV_LENGTH, status);
    printf(KYEL "\n*Testing TLV Too Short....\n" RESET);
    status = Crypto_TC_ProcessSecurity(buffer_TLV_LONG_b, &buffer_TLV_LONG_len, &tc_nist_processed_frame);
    ASSERT_EQ(CRYPTO_LIB_ERR_BAD_TLV_LENGTH, status);

    Crypto_Shutdown();
    free(buffer_nist_key_b);
    free(buffer_VERIFY_b);
    free(buffer_TRUTH_RESPONSE_b);
    free(buffer_TLV_LONG_b);
    free(buffer_TLV_SHORT_b);
    // free(tc_nist_processed_frame);
}

static int ut_build_otar_tc_frame(uint16_t mkid, const uint8_t iv[SDLS_IV_LEN], int num_keys, const uint16_t *ekids,
                                  const uint8_t (*key_vals)[SDLS_KEY_LEN], uint8_t *frame_out, int *frame_len_out)
{
    uint8_t       plaintext[SDLS_EKB_LEN * (SDLS_KEYID_LEN + SDLS_KEY_LEN)];
    uint8_t       ciphertext[SDLS_EKB_LEN * (SDLS_KEYID_LEN + SDLS_KEY_LEN)];
    uint8_t       mac[MAC_SIZE];
    crypto_key_t *mkp     = key_if->get_key(mkid);
    uint8_t       ecs     = CRYPTO_CIPHER_AES256_GCM;
    size_t        ekb_len = (size_t)num_keys * (SDLS_KEYID_LEN + SDLS_KEY_LEN);
    uint16_t      tlv_bytes;
    uint16_t      tlv_bits;
    int           total_len;
    int           idx = 0;
    int32_t       status;

    if (mkp == NULL)
    {
        return -1;
    }

    for (int i = 0; i < num_keys; i++)
    {
        size_t off         = (size_t)i * (SDLS_KEYID_LEN + SDLS_KEY_LEN);
        plaintext[off]     = (uint8_t)((ekids[i] >> 8) & 0xFFu);
        plaintext[off + 1] = (uint8_t)(ekids[i] & 0xFFu);
        memcpy(&plaintext[off + 2], key_vals[i], SDLS_KEY_LEN);
    }

    status = cryptography_if->cryptography_aead_encrypt(ciphertext, ekb_len, plaintext, ekb_len, mkp->value,
                                                        mkp->key_len, NULL, (uint8_t *)iv, SDLS_IV_LEN, mac, MAC_SIZE,
                                                        NULL, 0, CRYPTO_TRUE, CRYPTO_TRUE, CRYPTO_FALSE, &ecs, NULL,
                                                        NULL);
    if (status != CRYPTO_LIB_SUCCESS)
    {
        return -1;
    }

    tlv_bytes = (uint16_t)(SDLS_KEYID_LEN + SDLS_IV_LEN + ekb_len + MAC_SIZE);
    tlv_bits  = (uint16_t)(tlv_bytes * BYTE_LEN);
    total_len = TC_FRAME_HEADER_SIZE + TC_SEGMENT_HDR_SIZE + SPI_LEN + CCSDS_HDR_SIZE + ECSS_PUS_SIZE +
                SDLS_TLV_HDR_SIZE + tlv_bytes;

    frame_out[idx++] = 0x20;
    frame_out[idx++] = 0x03;
    frame_out[idx++] = (uint8_t)(((total_len - 1) >> 8) & 0x03);
    frame_out[idx++] = (uint8_t)((total_len - 1) & 0xFF);
    frame_out[idx++] = 0x00;

    frame_out[idx++] = 0xFF;
    frame_out[idx++] = 0x00;
    frame_out[idx++] = 0x00;

    frame_out[idx++] = 0x19;
    frame_out[idx++] = 0x80;
    frame_out[idx++] = 0xD0;
    frame_out[idx++] = 0x37;
    frame_out[idx++] = (uint8_t)((tlv_bytes >> 8) & 0xFFu);
    frame_out[idx++] = (uint8_t)(tlv_bytes & 0xFFu);

    frame_out[idx++] = 0x19;
    frame_out[idx++] = 0x7F;
    frame_out[idx++] = 0x0B;
    frame_out[idx++] = 0x00;

    frame_out[idx++] = PID_OTAR;
    frame_out[idx++] = (uint8_t)((tlv_bits >> 8) & 0xFFu);
    frame_out[idx++] = (uint8_t)(tlv_bits & 0xFFu);

    frame_out[idx++] = (uint8_t)((mkid >> 8) & 0xFFu);
    frame_out[idx++] = (uint8_t)(mkid & 0xFFu);
    memcpy(&frame_out[idx], iv, SDLS_IV_LEN);
    idx += SDLS_IV_LEN;
    memcpy(&frame_out[idx], ciphertext, ekb_len);
    idx += (int)ekb_len;
    memcpy(&frame_out[idx], mac, MAC_SIZE);
    idx += MAC_SIZE;

    *frame_len_out = idx;
    return 0;
}

static void ut_otar_setup_ep_sa0(SaInterface sa_iface)
{
    SecurityAssociation_t *test_association = NULL;

    sa_iface->sa_get_from_spi(1, &test_association);
    test_association->sa_state = SA_NONE;

    sa_iface->sa_get_from_spi(0, &test_association);
    test_association->sa_state       = SA_OPERATIONAL;
    test_association->ecs_len        = 1;
    test_association->ecs            = CRYPTO_CIPHER_NONE;
    test_association->est            = 0;
    test_association->ast            = 0;
    test_association->shsnf_len      = 0;
    test_association->arsn_len       = 0;
    test_association->arsnw          = 5;
    test_association->iv_len         = 0;
    test_association->shivf_len      = 0;
    test_association->gvcid_blk.tfvn = 0;
    test_association->gvcid_blk.scid = 3;
    test_association->gvcid_blk.vcid = 0;
}

UTEST(EP_KEY_MGMT, OTAR_REJECT_KEY_ACTIVE_SLOT)
{
    remove("sa_save_file.bin");
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_FALSE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_0_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_0_Managed_Parameters);

    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface sa_iface = get_sa_interface_inmemory();
    ut_otar_setup_ep_sa0(sa_iface);

    uint8_t       orig_key[SDLS_KEY_LEN];
    uint8_t       new_keys[1][SDLS_KEY_LEN];
    uint16_t      ekids[1]        = {140};
    uint8_t       iv[SDLS_IV_LEN] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B};
    uint8_t       frame[TC_MAX_FRAME_SIZE];
    int           frame_len = 0;
    TC_t          processed = {0};
    crypto_key_t *kp        = key_if->get_key(140);

    memset(orig_key, 0xAA, sizeof(orig_key));
    memset(new_keys[0], 0x11, sizeof(new_keys[0]));
    memcpy(kp->value, orig_key, SDLS_KEY_LEN);
    kp->key_len   = SDLS_KEY_LEN;
    kp->key_state = KEY_ACTIVE;

    ASSERT_EQ(0, ut_build_otar_tc_frame(0, iv, 1, ekids, new_keys, frame, &frame_len));
    status = Crypto_TC_ProcessSecurity(frame, &frame_len, &processed);
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_STATE_INVALID, status);
    ASSERT_EQ(KEY_ACTIVE, kp->key_state);
    ASSERT_EQ(0, memcmp(kp->value, orig_key, SDLS_KEY_LEN));

    Crypto_Shutdown();
}

UTEST(EP_KEY_MGMT, OTAR_REJECT_SA_BOUND_KEY)
{
    remove("sa_save_file.bin");
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_FALSE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_0_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_0_Managed_Parameters);

    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface sa_iface = get_sa_interface_inmemory();
    ut_otar_setup_ep_sa0(sa_iface);

    SecurityAssociation_t *sa_ptr = NULL;
    uint8_t                orig_ek[SDLS_KEY_LEN];
    uint8_t                orig_ak[SDLS_KEY_LEN];
    uint8_t                new_keys[1][SDLS_KEY_LEN];
    uint16_t               ekids[1];
    uint8_t                iv[SDLS_IV_LEN] = {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B};
    uint8_t                frame[TC_MAX_FRAME_SIZE];
    int                    frame_len = 0;
    TC_t                   processed = {0};

    /* SA_OPERATIONAL encryption key (ekid = 141) */
    crypto_key_t *kp141 = key_if->get_key(141);
    memset(orig_ek, 0xBB, sizeof(orig_ek));
    memset(new_keys[0], 0x22, sizeof(new_keys[0]));
    memcpy(kp141->value, orig_ek, SDLS_KEY_LEN);
    kp141->key_len   = SDLS_KEY_LEN;
    kp141->key_state = KEY_PREACTIVE;

    sa_iface->sa_get_from_spi(2, &sa_ptr);
    sa_ptr->sa_state = SA_OPERATIONAL;
    sa_ptr->est      = 1;
    sa_ptr->ekid     = 141;

    ekids[0] = 141;
    ASSERT_EQ(0, ut_build_otar_tc_frame(0, iv, 1, ekids, new_keys, frame, &frame_len));
    status = Crypto_TC_ProcessSecurity(frame, &frame_len, &processed);
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_STATE_INVALID, status);
    ASSERT_EQ(KEY_PREACTIVE, kp141->key_state);
    ASSERT_EQ(0, memcmp(kp141->value, orig_ek, SDLS_KEY_LEN));

    /* SA_KEYED authentication key (akid = 142) */
    crypto_key_t *kp142 = key_if->get_key(142);
    memset(orig_ak, 0xCC, sizeof(orig_ak));
    memset(new_keys[0], 0x33, sizeof(new_keys[0]));
    memcpy(kp142->value, orig_ak, SDLS_KEY_LEN);
    kp142->key_len   = SDLS_KEY_LEN;
    kp142->key_state = KEY_DEACTIVATED;

    sa_iface->sa_get_from_spi(3, &sa_ptr);
    sa_ptr->sa_state = SA_KEYED;
    sa_ptr->ast      = 1;
    sa_ptr->akid     = 142;

    iv[SDLS_IV_LEN - 1]++;
    ekids[0] = 142;
    memset(&processed, 0, sizeof(processed));
    ASSERT_EQ(0, ut_build_otar_tc_frame(0, iv, 1, ekids, new_keys, frame, &frame_len));
    status = Crypto_TC_ProcessSecurity(frame, &frame_len, &processed);
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_STATE_INVALID, status);
    ASSERT_EQ(KEY_DEACTIVATED, kp142->key_state);
    ASSERT_EQ(0, memcmp(kp142->value, orig_ak, SDLS_KEY_LEN));

    Crypto_Shutdown();
}

UTEST(EP_KEY_MGMT, OTAR_MULTI_KEY_ATOMICITY)
{
    remove("sa_save_file.bin");
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_FALSE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_0_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_0_Managed_Parameters);

    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface sa_iface = get_sa_interface_inmemory();
    ut_otar_setup_ep_sa0(sa_iface);

    uint8_t       orig_143[SDLS_KEY_LEN];
    uint8_t       orig_140[SDLS_KEY_LEN];
    uint8_t       new_keys[2][SDLS_KEY_LEN];
    uint8_t       iv[SDLS_IV_LEN] = {0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B};
    uint8_t       frame[TC_MAX_FRAME_SIZE];
    int           frame_len = 0;
    TC_t          processed = {0};
    crypto_key_t *kp140     = key_if->get_key(140);
    crypto_key_t *kp143     = key_if->get_key(143);

    memset(orig_140, 0xA0, sizeof(orig_140));
    memset(orig_143, 0xDD, sizeof(orig_143));
    memcpy(kp140->value, orig_140, SDLS_KEY_LEN);
    kp140->key_len   = SDLS_KEY_LEN;
    kp140->key_state = KEY_ACTIVE;
    memcpy(kp143->value, orig_143, SDLS_KEY_LEN);
    kp143->key_len   = SDLS_KEY_LEN;
    kp143->key_state = KEY_DESTROYED;

    /* Key 1 valid (143), Key 2 active (140): slot 143 must remain untouched */
    uint16_t ekids_active[2] = {143, 140};
    memset(new_keys[0], 0x44, sizeof(new_keys[0]));
    memset(new_keys[1], 0x55, sizeof(new_keys[1]));
    ASSERT_EQ(0, ut_build_otar_tc_frame(0, iv, 2, ekids_active, new_keys, frame, &frame_len));
    status = Crypto_TC_ProcessSecurity(frame, &frame_len, &processed);
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_STATE_INVALID, status);
    ASSERT_EQ(KEY_DESTROYED, kp143->key_state);
    ASSERT_EQ(0, memcmp(kp143->value, orig_143, SDLS_KEY_LEN));
    ASSERT_EQ(KEY_ACTIVE, kp140->key_state);
    ASSERT_EQ(0, memcmp(kp140->value, orig_140, SDLS_KEY_LEN));

    /* Key 1 valid (143), Key 2 master key (0): slot 143 must remain untouched */
    uint16_t ekids_mkid[2] = {143, 0};
    iv[SDLS_IV_LEN - 1]++;
    memset(&processed, 0, sizeof(processed));
    ASSERT_EQ(0, ut_build_otar_tc_frame(0, iv, 2, ekids_mkid, new_keys, frame, &frame_len));
    status = Crypto_TC_ProcessSecurity(frame, &frame_len, &processed);
    ASSERT_EQ(CRYPTO_LIB_ERROR, status);
    ASSERT_EQ(KEY_DESTROYED, kp143->key_state);
    ASSERT_EQ(0, memcmp(kp143->value, orig_143, SDLS_KEY_LEN));

    /* Duplicate Key ID in the same OTAR PDU: must fail closed without mutating slot 143 */
    uint16_t ekids_dup[2] = {143, 143};
    iv[SDLS_IV_LEN - 1]++;
    memset(&processed, 0, sizeof(processed));
    ASSERT_EQ(0, ut_build_otar_tc_frame(0, iv, 2, ekids_dup, new_keys, frame, &frame_len));
    status = Crypto_TC_ProcessSecurity(frame, &frame_len, &processed);
    ASSERT_EQ(CRYPTO_LIB_ERR_KEY_ID_ERROR, status);
    ASSERT_EQ(KEY_DESTROYED, kp143->key_state);
    ASSERT_EQ(0, memcmp(kp143->value, orig_143, SDLS_KEY_LEN));

    Crypto_Shutdown();
}

UTEST(EP_KEY_MGMT, OTAR_NOMINAL_UNBOUND_SLOTS)
{
    remove("sa_save_file.bin");
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_FALSE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    TCGvcidManagedParameters_t TC_0_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_0_Managed_Parameters);

    int status = Crypto_Init();
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    SaInterface sa_iface = get_sa_interface_inmemory();
    ut_otar_setup_ep_sa0(sa_iface);

    uint8_t       new_keys[3][SDLS_KEY_LEN];
    uint16_t      ekids[3]        = {144, 145, 146};
    uint8_t       iv[SDLS_IV_LEN] = {0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B};
    uint8_t       frame[TC_MAX_FRAME_SIZE];
    int           frame_len = 0;
    TC_t          processed = {0};
    crypto_key_t *kp144     = key_if->get_key(144);
    crypto_key_t *kp145     = key_if->get_key(145);
    crypto_key_t *kp146     = key_if->get_key(146);

    kp144->key_state = KEY_PREACTIVE;
    kp145->key_state = KEY_DEACTIVATED;
    kp146->key_state = KEY_DESTROYED;

    memset(new_keys[0], 0x71, sizeof(new_keys[0]));
    memset(new_keys[1], 0x72, sizeof(new_keys[1]));
    memset(new_keys[2], 0x73, sizeof(new_keys[2]));

    ASSERT_EQ(0, ut_build_otar_tc_frame(0, iv, 3, ekids, new_keys, frame, &frame_len));
    status = Crypto_TC_ProcessSecurity(frame, &frame_len, &processed);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, status);
    ASSERT_EQ(KEY_PREACTIVE, kp144->key_state);
    ASSERT_EQ(KEY_PREACTIVE, kp145->key_state);
    ASSERT_EQ(KEY_PREACTIVE, kp146->key_state);
    ASSERT_EQ(0, memcmp(kp144->value, new_keys[0], SDLS_KEY_LEN));
    ASSERT_EQ(0, memcmp(kp145->value, new_keys[1], SDLS_KEY_LEN));
    ASSERT_EQ(0, memcmp(kp146->value, new_keys[2], SDLS_KEY_LEN));

    Crypto_Shutdown();
}

UTEST_MAIN();