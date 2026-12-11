#include "crypto.h"
#include "sa_interface.h"
#include "utest.h"

static SecurityAssociation_t *bounds_sa(void)
{
    SecurityAssociation_t *sa = NULL;
    get_sa_interface_inmemory()->sa_get_from_spi(0, &sa);
    memset(sa, 0, sizeof(*sa));
    sa->sa_state       = SA_OPERATIONAL;
    sa->gvcid_blk.scid = 3;
    sa->gvcid_blk.vcid = 62;
    return sa;
}

UTEST(FRAME_BOUNDS, AOS_APPLY_COMPLETE_LAYOUT)
{
    remove("sa_save_file.bin");
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_AOS(CRYPTO_AOS_CREATE_FECF_TRUE, AOS_IGNORE_ANTI_REPLAY_TRUE, AOS_CHECK_FECF_FALSE, 0x3F,
                      SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    AOSGvcidManagedParameters_t mp = {0, 3, 62, AOS_NO_FECF, AOS_NO_FHEC, AOS_NO_IZ, 0, 8, AOS_NO_OCF, 1};
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_Add_AOS_Gvcid_Managed_Parameters(mp));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Init());
    SecurityAssociation_t *sa = bounds_sa();
    sa->iv_len = sa->shivf_len = 12;
    uint8_t frame[32]          = {0, 0xFE};
    uint8_t original[32];
    memcpy(original, frame, sizeof(frame));
    ASSERT_EQ(CRYPTO_LIB_ERR_AOS_FRAME_LENGTH_UNDERFLOW, Crypto_AOS_ApplySecurity(frame, 8));
    ASSERT_EQ(0, memcmp(frame, original, sizeof(frame)));
    ASSERT_EQ(CRYPTO_LIB_ERR_AOS_FRAME_LENGTH_UNDERFLOW, Crypto_AOS_ApplySecurity_WithCapacity(frame, 8, 8));
    aos_gvcid_managed_parameters_array[0].max_frame_size = 19;
    ASSERT_EQ(CRYPTO_LIB_ERR_AOS_FRAME_LENGTH_UNDERFLOW, Crypto_AOS_ApplySecurity(frame, 19));
    ASSERT_EQ(0, memcmp(frame, original, sizeof(frame)));
    aos_gvcid_managed_parameters_array[0].max_frame_size = 20;
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_AOS_ApplySecurity(frame, 20));
    aos_gvcid_managed_parameters_array[0].max_frame_size = 21;
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_AOS_ApplySecurity(frame, 21));
    aos_gvcid_managed_parameters_array[0].max_frame_size = 8;
    memcpy(frame, original, sizeof(frame));
    sa->iv_len = sa->shivf_len                       = 0;
    aos_gvcid_managed_parameters_array[0].aos_has_iz = AOS_HAS_IZ;
    aos_gvcid_managed_parameters_array[0].aos_iz_len = 65535;
    ASSERT_EQ(CRYPTO_LIB_ERR_AOS_FRAME_LENGTH_UNDERFLOW, Crypto_AOS_ApplySecurity(frame, 8));
    ASSERT_EQ(0, memcmp(frame, original, sizeof(frame)));
    aos_gvcid_managed_parameters_array[0].aos_has_iz     = AOS_NO_IZ;
    aos_gvcid_managed_parameters_array[0].max_frame_size = 9;
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_AOS_ApplySecurity(frame, 9));
    Crypto_Shutdown();
}

UTEST(FRAME_BOUNDS, AOS_PADDING_MUST_FIT_PDU)
{
    remove("sa_save_file.bin");
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_AOS(CRYPTO_AOS_CREATE_FECF_TRUE, AOS_IGNORE_ANTI_REPLAY_TRUE, AOS_CHECK_FECF_FALSE, 0x3F,
                      SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    AOSGvcidManagedParameters_t mp = {0, 3, 62, AOS_NO_FECF, AOS_NO_FHEC, AOS_NO_IZ, 0, 10, AOS_NO_OCF, 1};
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_Add_AOS_Gvcid_Managed_Parameters(mp));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Init());
    SecurityAssociation_t *sa = bounds_sa();
    sa->shplf_len             = 1;
    uint8_t  frame[10]        = {0, 0xFE, 0, 0, 0, 0, 0, 0, 16, 0xAA};
    AOS_t    output;
    uint16_t length = 0;
    memset(&output, 0, sizeof(output));
    ASSERT_EQ(CRYPTO_LIB_ERR_PARSED_PADDING, Crypto_AOS_ProcessSecurity(frame, sizeof(frame), &output, &length));
    frame[8] = 2;
    memset(&output, 0, sizeof(output));
    ASSERT_EQ(CRYPTO_LIB_ERR_PARSED_PADDING, Crypto_AOS_ProcessSecurity(frame, sizeof(frame), &output, &length));
    frame[8] = 1;
    memset(&output, 0, sizeof(output));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_AOS_ProcessSecurity(frame, sizeof(frame), &output, &length));
    ASSERT_EQ(0, output.aos_pdu_len);
    frame[8] = 0;
    memset(&output, 0, sizeof(output));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_AOS_ProcessSecurity(frame, sizeof(frame), &output, &length));
    ASSERT_EQ(1, output.aos_pdu_len);
    Crypto_Shutdown();
}

UTEST(FRAME_BOUNDS, TM_PADDING_MUST_FIT_PDU)
{
    remove("sa_save_file.bin");
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_TM(CRYPTO_TM_CREATE_FECF_TRUE, TM_IGNORE_ANTI_REPLAY_TRUE, TM_CHECK_FECF_FALSE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    TMGvcidManagedParameters_t mp = {0, 3, 0, TM_NO_FECF, 10, TM_NO_OCF, 1};
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_Add_TM_Gvcid_Managed_Parameters(mp));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Init());
    SecurityAssociation_t *sa = bounds_sa();
    sa->gvcid_blk.vcid        = 0;
    sa->shplf_len             = 1;
    uint8_t  frame[10]        = {0, 0x30, 0, 0, 0, 0, 0, 0, 16, 0xAA};
    TM_t     output;
    uint16_t length = 0;
    memset(&output, 0, sizeof(output));
    ASSERT_EQ(CRYPTO_LIB_ERR_PARSED_PADDING, Crypto_TM_ProcessSecurity(frame, sizeof(frame), &output, &length));
    frame[8] = 2;
    memset(&output, 0, sizeof(output));
    ASSERT_EQ(CRYPTO_LIB_ERR_PARSED_PADDING, Crypto_TM_ProcessSecurity(frame, sizeof(frame), &output, &length));
    frame[8] = 1;
    memset(&output, 0, sizeof(output));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_TM_ProcessSecurity(frame, sizeof(frame), &output, &length));
    ASSERT_EQ(0, output.tm_pdu_len);
    frame[8] = 0;
    memset(&output, 0, sizeof(output));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_TM_ProcessSecurity(frame, sizeof(frame), &output, &length));
    ASSERT_EQ(1, output.tm_pdu_len);
    Crypto_Shutdown();
}

UTEST(FRAME_BOUNDS, AOS_INSERT_ZONE_COUNTER_AND_OCF)
{
    remove("sa_save_file.bin");
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                            IV_INTERNAL);
    Crypto_Config_AOS(CRYPTO_AOS_CREATE_FECF_TRUE, AOS_IGNORE_ANTI_REPLAY_FALSE, AOS_CHECK_FECF_FALSE, 0x3F,
                      SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    Crypto_Config_TM(CRYPTO_TM_CREATE_FECF_TRUE, TM_IGNORE_ANTI_REPLAY_TRUE, TM_CHECK_FECF_FALSE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    enum
    {
        TEST_TAG_LEN = 16
    };
    uint8_t aos_frame[AOS_BASE_PRIMARYHEADER_SIZE + MAX_IZ_LEN + SPI_LEN + 4 + TEST_TAG_LEN + OCF_SIZE + FECF_SIZE] = {
        0, 0xFE};
    uint8_t                     tm_frame[TM_FRAME_PRIMARYHEADER_SIZE + SPI_LEN + 1] = {0, 0xFC};
    AOSGvcidManagedParameters_t aos_mp                                              = {
                                                     0, 3, 62, AOS_HAS_FECF, AOS_NO_FHEC, AOS_HAS_IZ, MAX_IZ_LEN + 1, sizeof(aos_frame), AOS_HAS_OCF, 1};
    TMGvcidManagedParameters_t tm_mp = {0, 15, 6, TM_NO_FECF, sizeof(tm_frame), TM_NO_OCF, 1};
    ASSERT_EQ(CRYPTO_LIB_ERR_INVALID_AOS_IZ_LENGTH, Crypto_Config_Add_AOS_Gvcid_Managed_Parameters(aos_mp));
    aos_mp.aos_iz_len = MAX_IZ_LEN;
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_Add_AOS_Gvcid_Managed_Parameters(aos_mp));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Config_Add_TM_Gvcid_Managed_Parameters(tm_mp));
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_Init());

    uint32_t               initial_fsr = Crypto_Get_FSR();
    SecurityAssociation_t *sa          = bounds_sa();
    sa->ast                            = 1;
    sa->akid                           = 130;
    sa->acs                            = CRYPTO_MAC_HMAC_SHA256;
    sa->acs_len                        = 1;
    sa->stmacf_len                     = TEST_TAG_LEN;
    sa->abm_len                        = sizeof(aos_frame);
    memset(sa->abm, 0xFF, sa->abm_len);
    sa->shsnf_len = sa->arsn_len = 1;
    sa->arsnw                    = 4;
    sa->shplf_len                = 1;
    memset(aos_frame + AOS_BASE_PRIMARYHEADER_SIZE, 0x55, MAX_IZ_LEN);
    size_t arsn_offset          = AOS_BASE_PRIMARYHEADER_SIZE + MAX_IZ_LEN + SPI_LEN;
    aos_frame[arsn_offset]      = 1;
    aos_frame[arsn_offset + 1]  = 1; // One byte of PDU padding.
    aos_frame[arsn_offset + 2]  = 0xAB;
    const uint8_t ocf[OCF_SIZE] = {0x80, 0x12, 0x34, 0x56};
    memcpy(aos_frame + sizeof(aos_frame) - FECF_SIZE - OCF_SIZE, ocf, sizeof(ocf));
    size_t        tag_offset = arsn_offset + 4;
    crypto_key_t *key        = key_if->get_key(sa->akid);
    uint8_t       authenticated_pdu[2];
    ASSERT_EQ(CRYPTO_LIB_SUCCESS,
              cryptography_if->cryptography_authenticate(
                  authenticated_pdu, sizeof(authenticated_pdu), aos_frame + arsn_offset + 2, sizeof(authenticated_pdu),
                  key->value, key->key_len, sa, NULL, 0, aos_frame + tag_offset, TEST_TAG_LEN, aos_frame, tag_offset,
                  CRYPTO_CIPHER_NONE, sa->acs, NULL));

    AOS_t    aos_output = {0};
    TM_t     tm_output  = {0};
    uint16_t length     = 0;
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_AOS_ProcessSecurity(aos_frame, sizeof(aos_frame), &aos_output, &length));
    ASSERT_EQ(1, sa->arsn[0]);
    ASSERT_EQ(0, memcmp(aos_output.aos_sec_header.iz, aos_frame + AOS_BASE_PRIMARYHEADER_SIZE, MAX_IZ_LEN));
    ASSERT_EQ(1, aos_output.aos_pdu_len);
    ASSERT_EQ(0, memcmp(aos_output.aos_sec_trailer.ocf, ocf, sizeof(ocf)));
    ASSERT_EQ(initial_fsr, Crypto_Get_FSR());

    ASSERT_EQ(CRYPTO_LIB_ERR_ARSN_OUTSIDE_WINDOW,
              Crypto_AOS_ProcessSecurity(aos_frame, sizeof(aos_frame), &aos_output, &length));
    ASSERT_EQ(1, sa->arsn[0]);
    ASSERT_EQ(initial_fsr, Crypto_Get_FSR());

    sa->sa_state                                 = SA_NONE;
    aos_frame[arsn_offset]                       = 2;
    aos_frame[sizeof(aos_frame) - FECF_SIZE - 1] = 0x57;
    ASSERT_EQ(CRYPTO_LIB_ERR_SA_NOT_OPERATIONAL,
              Crypto_AOS_ProcessSecurity(aos_frame, sizeof(aos_frame), &aos_output, &length));
    ASSERT_EQ(1, sa->arsn[0]);
    ASSERT_EQ(initial_fsr, Crypto_Get_FSR());

    sa                 = bounds_sa();
    sa->gvcid_blk.scid = 15;
    sa->gvcid_blk.vcid = 6;
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, Crypto_TM_ProcessSecurity(tm_frame, sizeof(tm_frame), &tm_output, &length));
    ASSERT_EQ(0, tm_output.tm_sec_trailer.ocf_field_len);
    ASSERT_EQ(initial_fsr, Crypto_Get_FSR());
    Crypto_Shutdown();
}

UTEST_MAIN();
