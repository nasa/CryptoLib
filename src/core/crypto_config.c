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

/*
** Includes
*/
#include <string.h>
#include "crypto.h"
#include "crypto_events.h"

#ifndef CRYPTOGRAPHY_TYPE_LOCAL
#define CRYPTOGRAPHY_TYPE_LOCAL CRYPTOGRAPHY_TYPE_LIBGCRYPT
#endif

/**
 * CCSDS Compliance Reference:
 * This file implements security configuration functions compliant with:
 * - CCSDS 355.0-B-2 (Space Data Link Security Protocol) Section 7 (Management)
 */

/*
** Global Variables
*/
CryptographyInterface cryptography_if = NULL;
KeyInterface          key_if          = NULL;
McInterface           mc_if           = NULL;
SaInterface           sa_if           = NULL;

SadbMariaDBConfig_t *sa_mariadb_config = NULL;

// Assign Defaults to configs, not initialized until user calls config function
CryptoConfigGlobal_t crypto_config_global = {
    UNINITIALIZED,         KEY_TYPE_UNINITIALIZED,          MC_TYPE_UNINITIALIZED,
    SA_TYPE_UNINITIALIZED, CRYPTOGRAPHY_TYPE_UNINITIALIZED, IV_INTERNAL};
CryptoConfigTC_t crypto_config_tc = {UNINITIALIZED,
                                     CRYPTO_TC_CREATE_FECF_FALSE,
                                     TC_PROCESS_SDLS_PDUS_FALSE,
                                     TC_HAS_PUS_HDR,
                                     TC_IGNORE_ANTI_REPLAY_FALSE,
                                     TC_IGNORE_SA_STATE_FALSE,
                                     TC_UNIQUE_SA_PER_MAP_ID_FALSE,
                                     TC_CHECK_FECF_FALSE,
                                     0x3F,
                                     SA_INCREMENT_NONTRANSMITTED_IV_FALSE};
CryptoConfigTM_t crypto_config_tm = {
    UNINITIALIZED, CRYPTO_TM_CREATE_FECF_FALSE,         TM_IGNORE_ANTI_REPLAY_FALSE, TM_CHECK_FECF_FALSE,
    0x3F,          SA_INCREMENT_NONTRANSMITTED_IV_FALSE};
CryptoConfigAOS_t crypto_config_aos = {
    UNINITIALIZED, CRYPTO_AOS_CREATE_FECF_FALSE,        AOS_IGNORE_ANTI_REPLAY_FALSE, AOS_CHECK_FECF_FALSE,
    0x3F,          SA_INCREMENT_NONTRANSMITTED_IV_FALSE};

CryptographyKmcCryptoServiceConfig_t *cryptography_kmc_crypto_config = NULL;
CamConfig_t                          *cam_config                     = NULL;

TCGvcidManagedParameters_t  tc_gvcid_managed_parameters_array[GVCID_MAN_PARAM_SIZE];
TMGvcidManagedParameters_t  tm_gvcid_managed_parameters_array[GVCID_MAN_PARAM_SIZE];
AOSGvcidManagedParameters_t aos_gvcid_managed_parameters_array[GVCID_MAN_PARAM_SIZE];

int tc_gvcid_counter  = 0;
int tm_gvcid_counter  = 0;
int aos_gvcid_counter = 0;

TCGvcidManagedParameters_t tc_gvcid_null_struct                 = {0, 0, 0, 0, 0, 0, 0};
TCGvcidManagedParameters_t tc_current_managed_parameters_struct = {0, 0, 0, 0, 0, 0, 0};

TMGvcidManagedParameters_t tm_gvcid_null_struct                 = {0, 0, 0, 0, 0, 0, 0};
TMGvcidManagedParameters_t tm_current_managed_parameters_struct = {0, 0, 0, 0, 0, 0, 0};

AOSGvcidManagedParameters_t aos_gvcid_null_struct                 = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
AOSGvcidManagedParameters_t aos_current_managed_parameters_struct = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0};

/**
 * @brief Function: crypto_free_config_structs
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 7 (Management)
 */
int32_t crypto_free_config_structs(void);

/*
** Initialization Functions
*/

/**
 * @brief Function: Crypto_SC_Init
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 7 (Management)
 */
int32_t Crypto_SC_Init(void)
{
    int32_t status = CRYPTO_LIB_SUCCESS;
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_NO_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    Crypto_Config_TM(CRYPTO_TM_CREATE_FECF_TRUE, TM_IGNORE_ANTI_REPLAY_FALSE, TM_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    Crypto_Config_AOS(CRYPTO_AOS_CREATE_FECF_TRUE, AOS_IGNORE_ANTI_REPLAY_FALSE, AOS_CHECK_FECF_TRUE, 0x3F,
                      SA_INCREMENT_NONTRANSMITTED_IV_TRUE);

    // TC
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_NO_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 2;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 3;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);

    // TM
    TMGvcidManagedParameters_t TM_UT_Managed_Parameters = {0, 0x0003, 1, TM_NO_FECF, 1786, TM_NO_OCF, 1};
    Crypto_Config_Add_TM_Gvcid_Managed_Parameters(TM_UT_Managed_Parameters);
    TM_UT_Managed_Parameters.vcid = 4;
    Crypto_Config_Add_TM_Gvcid_Managed_Parameters(TM_UT_Managed_Parameters);
    TM_UT_Managed_Parameters.vcid = 5;
    Crypto_Config_Add_TM_Gvcid_Managed_Parameters(TM_UT_Managed_Parameters);

    // AOS
    AOSGvcidManagedParameters_t AOS_UT_Managed_Parameters = {1,         0x0003, 6,    AOS_NO_FECF, AOS_NO_FHEC,
                                                             AOS_NO_IZ, 0,      1786, AOS_NO_OCF,  1};
    Crypto_Config_Add_AOS_Gvcid_Managed_Parameters(AOS_UT_Managed_Parameters);
    status = Crypto_Init();

    SecurityAssociation_t *sa_ptr = NULL;
    if (crypto_config_global.sa_type == SA_TYPE_MARIADB)
    {
        // mariadb_table_name = MARIADB_TC_TABLE_NAME;
        strncpy(mariadb_table_name, MARIADB_TC_TABLE_NAME, sizeof(mariadb_table_name));
    }
    sa_if->sa_get_from_spi(1, &sa_ptr);
    sa_ptr->gvcid_blk.vcid = 0;
    sa_if->sa_get_from_spi(2, &sa_ptr);
    sa_ptr->gvcid_blk.vcid = 2;
    sa_if->sa_get_from_spi(3, &sa_ptr);
    sa_ptr->sa_state       = SA_OPERATIONAL;
    sa_ptr->gvcid_blk.vcid = 3;
    sa_ptr->acs            = CRYPTO_MAC_HMAC_SHA256;
    sa_ptr->abm_len        = ABM_SIZE;
    sa_ptr->shivf_len      = 0;
    sa_ptr->iv_len         = 0;
    if (crypto_config_global.sa_type == SA_TYPE_MARIADB)
    {
        strncpy(mariadb_table_name, MARIADB_TM_TABLE_NAME, sizeof(mariadb_table_name));
    }
    sa_if->sa_get_from_spi(5, &sa_ptr);
    sa_ptr->sa_state       = SA_OPERATIONAL;
    sa_ptr->shsnf_len      = 0;
    sa_ptr->arsn_len       = 0;
    sa_ptr->gvcid_blk.vcid = 1;
    sa_if->sa_get_from_spi(6, &sa_ptr);
    sa_ptr->sa_state       = SA_OPERATIONAL;
    sa_ptr->ecs            = CRYPTO_CIPHER_AES256_GCM;
    sa_ptr->gvcid_blk.vcid = 4;
    sa_ptr->ekid           = 9;
    sa_ptr->akid           = 9;
    sa_ptr->shplf_len      = 0;
    sa_ptr->shivf_len      = 12;
    sa_ptr->iv_len         = 12;
    sa_ptr->abm_len        = ABM_SIZE;
    sa_if->sa_get_from_spi(7, &sa_ptr);
    sa_ptr->sa_state       = SA_OPERATIONAL;
    sa_ptr->abm_len        = ABM_SIZE;
    sa_ptr->acs            = CRYPTO_MAC_HMAC_SHA256;
    sa_ptr->ekid           = 130;
    sa_ptr->akid           = 130;
    sa_ptr->gvcid_blk.vcid = 5;
    sa_ptr->shivf_len      = 0;
    sa_ptr->iv_len         = 0;
    sa_if->sa_get_from_spi(10, &sa_ptr);
    sa_ptr->acs            = CRYPTO_MAC_HMAC_SHA256;
    sa_ptr->shsnf_len      = 2;
    sa_ptr->ekid           = 128;
    sa_ptr->akid           = 128;
    sa_ptr->gvcid_blk.vcid = 6;

    return status;
}

/**
 * @brief Function: Crypto_Init_TC_Unit_Test
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 7 (Management)
 */
int32_t Crypto_Init_TC_Unit_Test(void)
{
    int32_t status = CRYPTO_LIB_SUCCESS;
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TC(CRYPTO_TC_CREATE_FECF_TRUE, TC_PROCESS_SDLS_PDUS_TRUE, TC_HAS_PUS_HDR, TC_IGNORE_ANTI_REPLAY_FALSE,
                     TC_IGNORE_SA_STATE_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, TC_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // TC Tests
    TCGvcidManagedParameters_t TC_UT_Managed_Parameters = {0, 0x0003, 0, TC_HAS_FECF, TC_HAS_SEGMENT_HDRS, 1024, 1};
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 1;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 2;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    TC_UT_Managed_Parameters.vcid = 4;
    Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TC_UT_Managed_Parameters);
    status = Crypto_Init();
    return status;
}

/**
 * @brief Function: Crypto_Init_TM_Unit_Test
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 7 (Management)
 */
int32_t Crypto_Init_TM_Unit_Test(void)
{
    int32_t status = CRYPTO_LIB_SUCCESS;
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_TM(CRYPTO_TM_CREATE_FECF_TRUE, TM_IGNORE_ANTI_REPLAY_FALSE, TM_CHECK_FECF_TRUE, 0x3F,
                     SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // TM Tests
    TMGvcidManagedParameters_t TM_UT_Managed_Parameters = {0, 0x0003, 0, TM_HAS_FECF, 1786, TM_NO_OCF, 1};
    Crypto_Config_Add_TM_Gvcid_Managed_Parameters(TM_UT_Managed_Parameters);

    TM_UT_Managed_Parameters.scid     = 0x002c;
    TM_UT_Managed_Parameters.has_fecf = TM_NO_FECF;
    Crypto_Config_Add_TM_Gvcid_Managed_Parameters(TM_UT_Managed_Parameters);

    TM_UT_Managed_Parameters.scid    = 0x0042;
    TM_UT_Managed_Parameters.has_ocf = TM_HAS_OCF;
    Crypto_Config_Add_TM_Gvcid_Managed_Parameters(TM_UT_Managed_Parameters);

    status = Crypto_Init();
    return status;
}

/**
 * @brief Function: Crypto_Init_AOS_Unit_Test
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 7 (Management)
 */
int32_t Crypto_Init_AOS_Unit_Test(void)
{
    int32_t status = CRYPTO_LIB_SUCCESS;
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LOCAL,
                            IV_INTERNAL);
    Crypto_Config_AOS(CRYPTO_AOS_CREATE_FECF_TRUE, AOS_IGNORE_ANTI_REPLAY_FALSE, AOS_CHECK_FECF_TRUE, 0x3F,
                      SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
    // AOS Tests
    AOSGvcidManagedParameters_t AOS_UT_Managed_Parameters = {1,         0x0003, 0,    AOS_HAS_FECF, AOS_NO_FHEC,
                                                             AOS_NO_IZ, 0,      1786, AOS_NO_OCF,   1};
    Crypto_Config_Add_AOS_Gvcid_Managed_Parameters(AOS_UT_Managed_Parameters);

    AOS_UT_Managed_Parameters.scid     = 0x002c;
    AOS_UT_Managed_Parameters.has_fecf = AOS_NO_FECF;
    Crypto_Config_Add_AOS_Gvcid_Managed_Parameters(AOS_UT_Managed_Parameters);

    AOS_UT_Managed_Parameters.scid    = 0x0042;
    AOS_UT_Managed_Parameters.has_ocf = AOS_HAS_OCF;
    Crypto_Config_Add_AOS_Gvcid_Managed_Parameters(AOS_UT_Managed_Parameters);
    status = Crypto_Init();
    return status;
}

/**
 * @brief Function: Crypto_Init_With_Configs
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 7 (Management)
 */
int32_t Crypto_Init_With_Configs(CryptoConfigGlobal_t                 *crypto_config_p,
                                 TCGvcidManagedParameters_t           *gvcid_managed_parameters_p,
                                 SadbMariaDBConfig_t                  *sa_mariadb_config_p,
                                 CryptographyKmcCryptoServiceConfig_t *cryptography_kmc_crypto_config_p)
{
    int32_t status = CRYPTO_LIB_SUCCESS;
    if (crypto_config_p != NULL)
    {
        memcpy(&crypto_config_global, crypto_config_p, CRYPTO_GLOBAL_CONFIG_SIZE);
        crypto_config_global.init_status = INITIALIZED;
    }
    tc_gvcid_managed_parameters_array[0] = *gvcid_managed_parameters_p;
    sa_mariadb_config                    = sa_mariadb_config_p;
    cryptography_kmc_crypto_config       = cryptography_kmc_crypto_config_p;
    status                               = Crypto_Init();
    return status;
}

/**
 * @brief Function: Crypto_Init
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 7 (Management)
 */
int32_t Crypto_Init(void)
{
    int32_t status = CRYPTO_LIB_SUCCESS;

    if (crypto_config_global.init_status == UNINITIALIZED)
    {
        status = CRYPTO_CONFIGURATION_NOT_COMPLETE;
#ifdef DEBUG
        printf(KRED "ERROR: CryptoLib must be configured before intializing!\n" RESET);
#endif
        return status; // No configuration set -- return!
    }
    if (tc_gvcid_counter == 0 && tm_gvcid_counter == 0 && aos_gvcid_counter == 0)
    {
        status = CRYPTO_MANAGED_PARAM_CONFIGURATION_NOT_COMPLETE;
#ifdef DEBUG
        printf(KRED "ERROR: CryptoLib  Managed Parameters must be configured before intializing!\n" RESET);
#endif
        return status; // No Managed Parameter configuration set -- return!
    }

    /* Key Interface */
    if (key_if == NULL)
    {
        if (crypto_config_global.key_type == KEY_TYPE_CUSTOM)
        {
            key_if = get_key_interface_custom();
            if (key_if == NULL)
            {
                return CRYPTO_LIB_ERROR;
            }
        }
        else if (crypto_config_global.key_type == KEY_TYPE_INTERNAL)
        {
            key_if = get_key_interface_internal();
            if (key_if == NULL)
            {
                return CRYPTO_LIB_ERROR;
            }
        }
        else if (crypto_config_global.key_type == KEY_TYPE_FILE)
        {
            key_if = get_key_interface_file();
            if (key_if == NULL)
            {
                return CRYPTO_LIB_ERROR;
            }
        }
        else if (crypto_config_global.key_type == KEY_TYPE_KMC)
        {
            key_if = get_key_interface_kmc();
            if (key_if == NULL)
            {
                return CRYPTO_LIB_ERROR;
            }
        }
        else
        {
            return CRYPTO_LIB_ERROR;
        }
    }
    status = key_if->key_init();
    if (status != CRYPTO_LIB_SUCCESS)
    {
        return status;
    }

    /* MC Interface */
    if (mc_if == NULL)
    {
        if (crypto_config_global.mc_type == MC_TYPE_CUSTOM)
        {
            mc_if = get_mc_interface_custom();
            if (mc_if == NULL)
            {
                return CRYPTO_LIB_ERROR;
            }
        }
        else if (crypto_config_global.mc_type == MC_TYPE_DISABLED)
        {
            mc_if = get_mc_interface_disabled();
            if (mc_if == NULL)
            {
                return CRYPTO_LIB_ERROR;
            }
        }
        else if (crypto_config_global.mc_type == MC_TYPE_INTERNAL)
        {
            mc_if = get_mc_interface_internal();
            if (mc_if == NULL)
            {
                return CRYPTO_LIB_ERROR;
            }
        }
        else
        {
            return CRYPTO_LIB_ERROR;
        }
    }
    status = mc_if->mc_initialize();
    if (status != CRYPTO_LIB_SUCCESS)
    {
        return status;
    }

    /* SA Interface */
    if (sa_if == NULL)
    {
        // Prepare SA type from config
        if (crypto_config_global.sa_type == SA_TYPE_CUSTOM)
        {
            sa_if = get_sa_interface_custom();
            if (sa_if == NULL)
            {
                return CRYPTO_LIB_ERROR;
            }
        }
        else if (crypto_config_global.sa_type == SA_TYPE_INMEMORY)
        {
            sa_if = get_sa_interface_inmemory();
            if (sa_if == NULL)
            {
                return CRYPTO_LIB_ERROR;
            }
        }
        else if (crypto_config_global.sa_type == SA_TYPE_MARIADB)
        {
            if (sa_mariadb_config == NULL)
            {
                status = CRYPTO_MARIADB_CONFIGURATION_NOT_COMPLETE;
#ifdef DEBUG
                printf(KRED "ERROR: CryptoLib MariaDB must be configured before intializing!\n" RESET);
#endif
                return status; // MariaDB connection specified but no configuration exists, return!
            }
            sa_if = get_sa_interface_mariadb();
            if (sa_if == NULL)
            {
                return CRYPTO_LIB_ERROR;
            }
        }
        else
        {
            status = SADB_INVALID_SADB_TYPE;
            return status;
        }
    }

    /* Crypto Interface */
    // Determine which cryptographic module is in use
    if (cryptography_if == NULL)
    {
        if (crypto_config_global.cryptography_type == CRYPTOGRAPHY_TYPE_LIBGCRYPT)
        {
            cryptography_if = get_cryptography_interface_libgcrypt();
        }
        else if (crypto_config_global.cryptography_type == CRYPTOGRAPHY_TYPE_WOLFSSL)
        {
            cryptography_if = get_cryptography_interface_wolfssl();
        }
        else if (crypto_config_global.cryptography_type == CRYPTOGRAPHY_TYPE_OPENSSL)
        {
            cryptography_if = get_cryptography_interface_openssl();
        }
        else if (crypto_config_global.cryptography_type == CRYPTOGRAPHY_TYPE_CUSTOM)
        {
            cryptography_if = get_cryptography_interface_custom();
        }
        else if (crypto_config_global.cryptography_type == CRYPTOGRAPHY_TYPE_KMCCRYPTO)
        {
            if (cryptography_kmc_crypto_config != NULL)
            {
                cryptography_if = get_cryptography_interface_kmc_crypto_service();
            }
            else
            {
#ifdef DEBUG
                printf("KMC Crypto_Service not configured\n");
#endif
            }
        }
        if (cryptography_if == NULL)
        {
#ifdef DEBUG
            printf("Fatal Error: Unable to identify Cryptography Interface!\n");
#endif
            status = CRYPTOGRAPHY_INVALID_CRYPTO_INTERFACE_TYPE;
            return status;
        }
    }

    if (status == CRYPTO_LIB_SUCCESS)
    {
        // Initialize the cryptography library.
        status = cryptography_if->cryptography_init();
        if (status != CRYPTO_LIB_SUCCESS)
        {
#ifdef DEBUG
            fprintf(stderr, "Fatal Error: Unable to initialize Cryptography Interface.\n");
#endif
        }
        if (status == CRYPTO_LIB_SUCCESS)
        {
            // Configure the cryptography library.
            status = cryptography_if->cryptography_config();
        }

        if (status != CRYPTO_LIB_SUCCESS)
        {
#ifdef DEBUG
            fprintf(stderr, "Fatal Error: Unable to configure Cryptography Interface.\n");
#endif
        }
        if (status == CRYPTO_LIB_SUCCESS)
        {
            // Init Security Associations
            status = sa_if->sa_init();
            if (status == CRYPTO_LIB_SUCCESS)
            {
                status = sa_if->sa_config();

                if (status == CRYPTO_LIB_SUCCESS)
                {
                    status = Crypto_Local_Init();
                }

                if (status == CRYPTO_LIB_SUCCESS)
                {
                    status = Crypto_Local_Config();
                }

                if (status == CRYPTO_LIB_SUCCESS)
                {
                    // Init table for CRC calculations
                    status = Crypto_Calc_CRC_Init_Table();
                }

                if (status == CRYPTO_LIB_SUCCESS)
                {
                    // cFS Standard Initialized Message
#ifdef DEBUG
                    printf(KBLU "Crypto Lib Intialized.  Version %d.%d.%d\n" RESET, CRYPTO_LIB_MAJOR_VERSION,
                           CRYPTO_LIB_MINOR_VERSION, CRYPTO_LIB_REVISION);
#endif
                }
            }
            else
            {
#ifdef DEBUG
                printf(KBLU "Error, CryptoLib NOT Intialized, sa_init() returned error:%d  Version %d.%d.%d\n" RESET,
                       status, CRYPTO_LIB_MAJOR_VERSION, CRYPTO_LIB_MINOR_VERSION, CRYPTO_LIB_REVISION);
#endif
            }
        }
    }

    crypto_config_global.init_status = status == CRYPTO_LIB_SUCCESS ? INITIALIZED : UNINITIALIZED;
    return status;
}

/**
 * @brief Function: Crypto_Shutdown
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 7 (Management)
 */
int32_t Crypto_Shutdown(void)
{
    int32_t status = CRYPTO_LIB_SUCCESS;

    // current_managed_parameters = NULL;
    tc_current_managed_parameters_struct = tc_gvcid_null_struct;
    for (int i = 0; i <= tc_gvcid_counter; i++)
    {
        tc_gvcid_managed_parameters_array[i] = tc_gvcid_null_struct;
    }

    tm_current_managed_parameters_struct = tm_gvcid_null_struct;
    for (int i = 0; i <= tm_gvcid_counter; i++)
    {
        tm_gvcid_managed_parameters_array[i] = tm_gvcid_null_struct;
    }

    aos_current_managed_parameters_struct = aos_gvcid_null_struct;
    for (int i = 0; i <= aos_gvcid_counter; i++)
    {
        aos_gvcid_managed_parameters_array[i] = aos_gvcid_null_struct;
    }

    tc_gvcid_counter  = 0;
    tm_gvcid_counter  = 0;
    aos_gvcid_counter = 0;

    if (key_if != NULL)
    {
        key_if->key_shutdown();
        key_if = NULL;
    }

    if (mc_if != NULL)
    {
        mc_if->mc_shutdown();
        mc_if = NULL;
    }

    if (sa_if != NULL)
    {
        sa_if->sa_close();
        sa_if = NULL;
    }

    if (cryptography_if != NULL)
    {
        cryptography_if->cryptography_shutdown();
        cryptography_if = NULL;
    }

    crypto_free_config_structs();

    return status;
}

/**
 * @brief Function: Crypto_Config_CryptoLib
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 7 (Management)
 */
int32_t Crypto_Config_CryptoLib(uint8_t key_type, uint8_t mc_type, uint8_t sa_type, uint8_t cryptography_type,
                                uint8_t iv_type)
{
    int32_t status                         = CRYPTO_LIB_SUCCESS;
    crypto_config_global.init_status       = INITIALIZED;
    crypto_config_global.key_type          = key_type;
    crypto_config_global.mc_type           = mc_type;
    crypto_config_global.sa_type           = sa_type;
    crypto_config_global.cryptography_type = cryptography_type;
    crypto_config_global.iv_type           = iv_type;
    return status;
}

int32_t Crypto_Config_TC(uint8_t crypto_create_fecf, uint8_t process_sdls_pdus, uint8_t has_pus_hdr,
                         uint8_t ignore_anti_replay, uint8_t ignore_sa_state, uint8_t unique_sa_per_mapid,
                         uint8_t crypto_check_fecf, uint8_t vcid_bitmask, uint8_t crypto_increment_nontransmitted_iv)
{
    int32_t status                                      = CRYPTO_LIB_SUCCESS;
    crypto_config_tc.init_status                        = INITIALIZED;
    crypto_config_tc.crypto_create_fecf                 = crypto_create_fecf;
    crypto_config_tc.process_sdls_pdus                  = process_sdls_pdus;
    crypto_config_tc.has_pus_hdr                        = has_pus_hdr;
    crypto_config_tc.ignore_anti_replay                 = ignore_anti_replay;
    crypto_config_tc.ignore_sa_state                    = ignore_sa_state;
    crypto_config_tc.unique_sa_per_mapid                = unique_sa_per_mapid;
    crypto_config_tc.crypto_check_fecf                  = crypto_check_fecf;
    crypto_config_tc.vcid_bitmask                       = vcid_bitmask;
    crypto_config_tc.crypto_increment_nontransmitted_iv = crypto_increment_nontransmitted_iv;
    return status;
}

int32_t Crypto_Config_TM(uint8_t crypto_create_fecf, uint8_t ignore_anti_replay, uint8_t crypto_check_fecf,
                         uint8_t vcid_bitmask, uint8_t crypto_increment_nontransmitted_iv)
{
    int32_t status                                      = CRYPTO_LIB_SUCCESS;
    crypto_config_tm.init_status                        = INITIALIZED;
    crypto_config_tm.crypto_create_fecf                 = crypto_create_fecf;
    crypto_config_tm.ignore_anti_replay                 = ignore_anti_replay;
    crypto_config_tm.crypto_check_fecf                  = crypto_check_fecf;
    crypto_config_tm.vcid_bitmask                       = vcid_bitmask;
    crypto_config_tm.crypto_increment_nontransmitted_iv = crypto_increment_nontransmitted_iv;
    return status;
}

int32_t Crypto_Config_AOS(uint8_t crypto_create_fecf, uint8_t ignore_anti_replay, uint8_t crypto_check_fecf,
                          uint8_t vcid_bitmask, uint8_t crypto_increment_nontransmitted_iv)
{
    int32_t status                                       = CRYPTO_LIB_SUCCESS;
    crypto_config_aos.init_status                        = INITIALIZED;
    crypto_config_aos.crypto_create_fecf                 = crypto_create_fecf;
    crypto_config_aos.ignore_anti_replay                 = ignore_anti_replay;
    crypto_config_aos.crypto_check_fecf                  = crypto_check_fecf;
    crypto_config_aos.vcid_bitmask                       = vcid_bitmask;
    crypto_config_aos.crypto_increment_nontransmitted_iv = crypto_increment_nontransmitted_iv;
    return status;
}

/**
 * @brief Function: Crypto_Config_MariaDB
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 7 (Management)
 */
int32_t Crypto_Config_MariaDB(char *mysql_hostname, char *mysql_database, uint16_t mysql_port,
                              uint8_t mysql_require_secure_transport, uint8_t mysql_tls_verify_server,
                              char *mysql_tls_ca, char *mysql_tls_capath, char *mysql_mtls_cert, char *mysql_mtls_key,
                              char *mysql_mtls_client_key_password, char *mysql_username, char *mysql_password)
{
    int32_t status    = CRYPTO_LIB_ERROR;
    sa_mariadb_config = (SadbMariaDBConfig_t *)calloc(1, SADB_MARIADB_CONFIG_SIZE);
    if (sa_mariadb_config != NULL)
    {
        status = CRYPTO_LIB_SUCCESS;

        // Copy all string parameters, checking for errors
        if (status == CRYPTO_LIB_SUCCESS)
            status = crypto_deep_copy_string(mysql_username, &sa_mariadb_config->mysql_username);
        if (status == CRYPTO_LIB_SUCCESS)
            status = crypto_deep_copy_string(mysql_password, &sa_mariadb_config->mysql_password);
        if (status == CRYPTO_LIB_SUCCESS)
            status = crypto_deep_copy_string(mysql_hostname, &sa_mariadb_config->mysql_hostname);
        if (status == CRYPTO_LIB_SUCCESS)
            status = crypto_deep_copy_string(mysql_database, &sa_mariadb_config->mysql_database);

        sa_mariadb_config->mysql_port = mysql_port;

        /*start - encrypted connection related parameters*/
        if (status == CRYPTO_LIB_SUCCESS)
            status = crypto_deep_copy_string(mysql_mtls_cert, &sa_mariadb_config->mysql_mtls_cert);
        if (status == CRYPTO_LIB_SUCCESS)
            status = crypto_deep_copy_string(mysql_mtls_key, &sa_mariadb_config->mysql_mtls_key);
        if (status == CRYPTO_LIB_SUCCESS)
            status = crypto_deep_copy_string(mysql_tls_ca, &sa_mariadb_config->mysql_mtls_ca);
        if (status == CRYPTO_LIB_SUCCESS)
            status = crypto_deep_copy_string(mysql_tls_capath, &sa_mariadb_config->mysql_mtls_capath);

        sa_mariadb_config->mysql_tls_verify_server = mysql_tls_verify_server;

        if (status == CRYPTO_LIB_SUCCESS)
            status = crypto_deep_copy_string(mysql_mtls_client_key_password,
                                             &sa_mariadb_config->mysql_mtls_client_key_password);

        sa_mariadb_config->mysql_require_secure_transport = mysql_require_secure_transport;
        /*end - encrypted connection related parameters*/

        // If any string copying failed, clean up
        if (status != CRYPTO_LIB_SUCCESS)
        {
            if (sa_mariadb_config->mysql_username)
                free(sa_mariadb_config->mysql_username);
            if (sa_mariadb_config->mysql_password)
                free(sa_mariadb_config->mysql_password);
            if (sa_mariadb_config->mysql_hostname)
                free(sa_mariadb_config->mysql_hostname);
            if (sa_mariadb_config->mysql_database)
                free(sa_mariadb_config->mysql_database);
            if (sa_mariadb_config->mysql_mtls_cert)
                free(sa_mariadb_config->mysql_mtls_cert);
            if (sa_mariadb_config->mysql_mtls_key)
                free(sa_mariadb_config->mysql_mtls_key);
            if (sa_mariadb_config->mysql_mtls_ca)
                free(sa_mariadb_config->mysql_mtls_ca);
            if (sa_mariadb_config->mysql_mtls_capath)
                free(sa_mariadb_config->mysql_mtls_capath);
            if (sa_mariadb_config->mysql_mtls_client_key_password)
                free(sa_mariadb_config->mysql_mtls_client_key_password);
            free(sa_mariadb_config);
            sa_mariadb_config = NULL;
        }
    }
    return status;
}

int32_t Crypto_Config_Kmc_Crypto_Service(char *protocol, char *kmc_crypto_hostname, uint16_t kmc_crypto_port,
                                         char *kmc_crypto_app, char *kmc_tls_ca_bundle, char *kmc_tls_ca_path,
                                         uint8_t kmc_ignore_ssl_hostname_validation, char *mtls_client_cert_path,
                                         char *mtls_client_cert_type, char *mtls_client_key_path,
                                         char *mtls_client_key_pass, char *mtls_issuer_cert)
{
    int32_t status = CRYPTO_LIB_SUCCESS;
    cryptography_kmc_crypto_config =
        (CryptographyKmcCryptoServiceConfig_t *)calloc(1, CRYPTOGRAPHY_KMC_CRYPTO_SERVICE_CONFIG_SIZE);

    if (cryptography_kmc_crypto_config == NULL)
    {
        return CRYPTO_LIB_ERROR;
    }

    // Copy string parameters, checking for errors
    if (status == CRYPTO_LIB_SUCCESS)
        status = crypto_deep_copy_string(protocol, &cryptography_kmc_crypto_config->protocol);
    if (status == CRYPTO_LIB_SUCCESS)
        status = crypto_deep_copy_string(kmc_crypto_hostname, &cryptography_kmc_crypto_config->kmc_crypto_hostname);

    cryptography_kmc_crypto_config->kmc_crypto_port = kmc_crypto_port;

    if (kmc_crypto_app != NULL)
    {
        if (status == CRYPTO_LIB_SUCCESS)
            status = crypto_deep_copy_string(kmc_crypto_app, &cryptography_kmc_crypto_config->kmc_crypto_app_uri);
    }
    else
    {
        char *crypto_service_tmp = (char *)"crypto-service";
        if (status == CRYPTO_LIB_SUCCESS)
            status = crypto_deep_copy_string(crypto_service_tmp, &cryptography_kmc_crypto_config->kmc_crypto_app_uri);
    }

    if (status == CRYPTO_LIB_SUCCESS)
        status = crypto_deep_copy_string(mtls_client_cert_path, &cryptography_kmc_crypto_config->mtls_client_cert_path);
    if (status == CRYPTO_LIB_SUCCESS)
        status = crypto_deep_copy_string(mtls_client_cert_type, &cryptography_kmc_crypto_config->mtls_client_cert_type);
    if (status == CRYPTO_LIB_SUCCESS)
        status = crypto_deep_copy_string(mtls_client_key_path, &cryptography_kmc_crypto_config->mtls_client_key_path);
    if (status == CRYPTO_LIB_SUCCESS)
        status = crypto_deep_copy_string(mtls_client_key_pass, &cryptography_kmc_crypto_config->mtls_client_key_pass);
    if (status == CRYPTO_LIB_SUCCESS)
        status = crypto_deep_copy_string(kmc_tls_ca_bundle, &cryptography_kmc_crypto_config->mtls_ca_bundle);
    if (status == CRYPTO_LIB_SUCCESS)
        status = crypto_deep_copy_string(kmc_tls_ca_path, &cryptography_kmc_crypto_config->mtls_ca_path);
    if (status == CRYPTO_LIB_SUCCESS)
        status = crypto_deep_copy_string(mtls_issuer_cert, &cryptography_kmc_crypto_config->mtls_issuer_cert);

    cryptography_kmc_crypto_config->ignore_ssl_hostname_validation = kmc_ignore_ssl_hostname_validation;

    // If any string copying failed, clean up
    if (status != CRYPTO_LIB_SUCCESS)
    {
        if (cryptography_kmc_crypto_config->protocol)
            free(cryptography_kmc_crypto_config->protocol);
        if (cryptography_kmc_crypto_config->kmc_crypto_hostname)
            free(cryptography_kmc_crypto_config->kmc_crypto_hostname);
        if (cryptography_kmc_crypto_config->kmc_crypto_app_uri)
            free(cryptography_kmc_crypto_config->kmc_crypto_app_uri);
        if (cryptography_kmc_crypto_config->mtls_client_cert_path)
            free(cryptography_kmc_crypto_config->mtls_client_cert_path);
        if (cryptography_kmc_crypto_config->mtls_client_cert_type)
            free(cryptography_kmc_crypto_config->mtls_client_cert_type);
        if (cryptography_kmc_crypto_config->mtls_client_key_path)
            free(cryptography_kmc_crypto_config->mtls_client_key_path);
        if (cryptography_kmc_crypto_config->mtls_client_key_pass)
            free(cryptography_kmc_crypto_config->mtls_client_key_pass);
        if (cryptography_kmc_crypto_config->mtls_ca_bundle)
            free(cryptography_kmc_crypto_config->mtls_ca_bundle);
        if (cryptography_kmc_crypto_config->mtls_ca_path)
            free(cryptography_kmc_crypto_config->mtls_ca_path);
        if (cryptography_kmc_crypto_config->mtls_issuer_cert)
            free(cryptography_kmc_crypto_config->mtls_issuer_cert);
        free(cryptography_kmc_crypto_config);
        cryptography_kmc_crypto_config = NULL;
    }

    return status;
}

/**
 * @brief Function: Crypto_Config_Cam
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 7 (Management)
 */
int32_t Crypto_Config_Cam(uint8_t cam_enabled, char *cookie_file_path, char *keytab_file_path, uint8_t login_method,
                          char *access_manager_uri, char *username, char *cam_home)
{
    int32_t status = CRYPTO_LIB_SUCCESS;

    cam_config = (CamConfig_t *)calloc(1, CAM_CONFIG_SIZE);
    if (cam_config == NULL)
    {
        return CRYPTO_LIB_ERROR;
    }

    if (!cookie_file_path || !access_manager_uri || !username || !cam_home ||
        (login_method == CAM_LOGIN_KEYTAB_FILE && keytab_file_path == NULL))
    {
        free(cam_config);
        cam_config = NULL;
        return CAM_CONFIG_NOT_SUPPORTED_ERROR;
    }

    if (Crypto_is_safe_username(username) != CRYPTO_LIB_SUCCESS)
    {
        free(cam_config);
        cam_config = NULL;
        return CAM_CONFIG_NOT_SUPPORTED_ERROR;
    }

    if (login_method == CAM_LOGIN_KEYTAB_FILE && keytab_file_path != NULL &&
        Crypto_is_safe_path(keytab_file_path) != CRYPTO_LIB_SUCCESS)
    {
        free(cam_config);
        cam_config = NULL;
        return CAM_CONFIG_NOT_SUPPORTED_ERROR;
    }

    cam_config->cam_enabled  = cam_enabled;
    cam_config->login_method = login_method;

    // Copy string parameters, checking for errors
    if (status == CRYPTO_LIB_SUCCESS)
        status = crypto_deep_copy_string(cookie_file_path, &cam_config->cookie_file_path);
    if (status == CRYPTO_LIB_SUCCESS)
        status = crypto_deep_copy_string(keytab_file_path, &cam_config->keytab_file_path);
    if (status == CRYPTO_LIB_SUCCESS)
        status = crypto_deep_copy_string(access_manager_uri, &cam_config->access_manager_uri);
    if (status == CRYPTO_LIB_SUCCESS)
        status = crypto_deep_copy_string(username, &cam_config->username);
    if (status == CRYPTO_LIB_SUCCESS)
        status = crypto_deep_copy_string(cam_home, &cam_config->cam_home);

    // If any string copying failed, clean up
    if (status != CRYPTO_LIB_SUCCESS)
    {
        if (cam_config->cookie_file_path)
            free(cam_config->cookie_file_path);
        if (cam_config->keytab_file_path)
            free(cam_config->keytab_file_path);
        if (cam_config->access_manager_uri)
            free(cam_config->access_manager_uri);
        if (cam_config->username)
            free(cam_config->username);
        if (cam_config->cam_home)
            free(cam_config->cam_home);
        free(cam_config);
        cam_config = NULL;
    }

    return status;
}

int32_t Crypto_Config_Add_TC_Gvcid_Managed_Parameters(TCGvcidManagedParameters_t gvcid_managed_parameters_struct)
{
    int32_t status = CRYPTO_LIB_SUCCESS;
    if (tc_gvcid_counter >= GVCID_MAN_PARAM_SIZE)
    {
        status = CRYPTO_LIB_ERR_EXCEEDS_MANAGED_PARAMETER_MAX_LIMIT;
    }
    else if (gvcid_managed_parameters_struct.max_frame_size > TC_MAX_FRAME_SIZE)
    {
        status = CRYPTO_LIB_ERR_TC_FRAME_SIZE_EXCEEDS_SPEC_LIMIT;
    }
    else if (gvcid_managed_parameters_struct.max_frame_size < TC_MIN_FRAME_SIZE)
    {
        status = CRYPTO_LIB_ERR_INPUT_FRAME_TOO_SHORT_FOR_TC_STANDARD;
    }
    else
    {
        tc_gvcid_managed_parameters_array[tc_gvcid_counter] = gvcid_managed_parameters_struct;
        tc_gvcid_counter++;
    }

    return status;
}

int32_t Crypto_Config_Add_TM_Gvcid_Managed_Parameters(TMGvcidManagedParameters_t gvcid_managed_parameters_struct)
{
    int32_t status = CRYPTO_LIB_SUCCESS;
    if (tm_gvcid_counter >= GVCID_MAN_PARAM_SIZE)
    {
        status = CRYPTO_LIB_ERR_EXCEEDS_MANAGED_PARAMETER_MAX_LIMIT;
    }
    else if (gvcid_managed_parameters_struct.max_frame_size > TM_MAX_FRAME_SIZE)
    {
        status = CRYPTO_LIB_ERR_TM_FRAME_SIZE_EXCEEDS_SPEC_LIMIT;
    }
    else if (gvcid_managed_parameters_struct.max_frame_size < TM_FRAME_PRIMARYHEADER_SIZE)
    {
        status = CRYPTO_LIB_ERR_TM_MAN_PARAM_FL_TOO_SHORT;
    }
    else
    {
        tm_gvcid_managed_parameters_array[tm_gvcid_counter] = gvcid_managed_parameters_struct;
        tm_gvcid_counter++;
    }

    return status;
}

int32_t Crypto_Config_Add_AOS_Gvcid_Managed_Parameters(AOSGvcidManagedParameters_t gvcid_managed_parameters_struct)
{
    int32_t status = CRYPTO_LIB_SUCCESS;

    if (aos_gvcid_counter >= GVCID_MAN_PARAM_SIZE)
    {
        status = CRYPTO_LIB_ERR_EXCEEDS_MANAGED_PARAMETER_MAX_LIMIT;
    }
    else if (gvcid_managed_parameters_struct.max_frame_size > AOS_MAX_FRAME_SIZE)
    {
        status = CRYPTO_LIB_ERR_AOS_FRAME_SIZE_EXCEEDS_SPEC_LIMIT;
    }
    else if (gvcid_managed_parameters_struct.max_frame_size < AOS_BASE_PRIMARYHEADER_SIZE + SPI_LEN)
    {
        status = CRYPTO_LIB_ERR_AOS_MAN_PARAM_FL_TOO_SHORT;
    }
    else if (gvcid_managed_parameters_struct.aos_has_iz == AOS_HAS_IZ &&
             gvcid_managed_parameters_struct.aos_iz_len > MAX_IZ_LEN)
    {
        status = CRYPTO_LIB_ERR_INVALID_AOS_IZ_LENGTH;
    }
    else
    {
        aos_gvcid_managed_parameters_array[aos_gvcid_counter] = gvcid_managed_parameters_struct;
        aos_gvcid_counter++;
    }

    return status;
}

/**
 * @brief Function: crypto_free_config_structs
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 7 (Management)
 */
int32_t crypto_free_config_structs(void)
{
    int32_t status = CRYPTO_LIB_SUCCESS;

    crypto_config_global.init_status = UNINITIALIZED;
    crypto_config_tc.init_status     = UNINITIALIZED;
    crypto_config_tm.init_status     = UNINITIALIZED;
    crypto_config_aos.init_status    = UNINITIALIZED;

    // Config structs with char* types that are malloc'd and must be freed individually.
    if (sa_mariadb_config != NULL)
    {
        free(sa_mariadb_config->mysql_username);
        free(sa_mariadb_config->mysql_password);
        free(sa_mariadb_config->mysql_hostname);
        free(sa_mariadb_config->mysql_database);
        free(sa_mariadb_config->mysql_mtls_cert);
        free(sa_mariadb_config->mysql_mtls_key);
        free(sa_mariadb_config->mysql_mtls_ca);
        free(sa_mariadb_config->mysql_mtls_capath);
        free(sa_mariadb_config->mysql_mtls_client_key_password);
        free(sa_mariadb_config);
        sa_mariadb_config = NULL;
    }
    if (cryptography_kmc_crypto_config != NULL)
    {
        free(cryptography_kmc_crypto_config->kmc_crypto_hostname);
        free(cryptography_kmc_crypto_config->protocol);
        free(cryptography_kmc_crypto_config->kmc_crypto_app_uri);
        free(cryptography_kmc_crypto_config->mtls_client_cert_path);
        free(cryptography_kmc_crypto_config->mtls_client_cert_type);
        free(cryptography_kmc_crypto_config->mtls_client_key_path);
        free(cryptography_kmc_crypto_config->mtls_client_key_pass);
        free(cryptography_kmc_crypto_config->mtls_ca_bundle);
        free(cryptography_kmc_crypto_config->mtls_ca_path);
        free(cryptography_kmc_crypto_config->mtls_issuer_cert);
        free(cryptography_kmc_crypto_config);
        cryptography_kmc_crypto_config = NULL;
    }
    if (cam_config != NULL)
    {
        free(cam_config->cookie_file_path);
        free(cam_config->keytab_file_path);
        free(cam_config->access_manager_uri);
        free(cam_config->username);
        free(cam_config->cam_home);
        free(cam_config);
        cam_config = NULL;
    }

    return status;
}

/**
 * @brief Function: crypto_deep_copy_string
 *  Used to malloc a local copy of an externally referenced string. The string MUST BE null-terminated.
 * @param src_string: Pointer to externally-memory-managed string.
 * @param dst_string: Pointer to store the locally-memory-managed string copy.
 * @return int32_t: Success/Failure status.
 **/

int32_t crypto_deep_copy_string(char *src_string, char **dst_string)
{
    if (dst_string == NULL)
    {
        return CRYPTO_LIB_ERR_NULL_BUFFER;
    }

    if (src_string == NULL)
    {
        *dst_string = NULL;
        return CRYPTO_LIB_SUCCESS;
    }

    // Note that the strlen() function doesn't count the null character \0 while calculating the length.
    *dst_string = malloc((strlen(src_string) + 1) * sizeof(char));
    if (*dst_string == NULL)
    {
        return CRYPTO_LIB_ERROR;
    }

    memcpy(*dst_string, src_string, strlen(src_string) + 1);
    return CRYPTO_LIB_SUCCESS;
}

/**
 * @brief Function: Crypto_Local_Config
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 7 (Management)
 */
int32_t Crypto_Local_Config(void)
{
    // Initial TM configuration
    // tm_frame.tm_sec_header.spi = 1;

    if (log_count == 0)
    {
        // Initialize Log
        log_summary.num_se = 2;
        log_summary.rs     = LOG_SIZE;
        // Add a two messages to the log
        log_summary.rs--;
        mc_log.blk[log_count].emt      = STARTUP_EID;
        mc_log.blk[log_count].emv[0]   = 0x4E;
        mc_log.blk[log_count].emv[1]   = 0x41;
        mc_log.blk[log_count].emv[2]   = 0x53;
        mc_log.blk[log_count].emv[3]   = 0x41;
        mc_log.blk[log_count++].em_len = 4;
        log_summary.rs--;
        mc_log.blk[log_count].emt      = STARTUP_EID;
        mc_log.blk[log_count].emv[0]   = 0x4E;
        mc_log.blk[log_count].emv[1]   = 0x41;
        mc_log.blk[log_count].emv[2]   = 0x53;
        mc_log.blk[log_count].emv[3]   = 0x41;
        mc_log.blk[log_count++].em_len = 4;
    }

    return CRYPTO_LIB_SUCCESS;
}

/**
 * @brief Function: Crypto_Local_Init
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 7 (Management)
 */
int32_t Crypto_Local_Init(void)
{
    // Initialize CLCW
    clcw.cwt    = 0; // Control Word Type "0"
    clcw.cvn    = 0; // CLCW Version Number "00"
    clcw.sf     = 0; // Status Field
    clcw.cie    = 1; // COP In Effect
    clcw.vci    = 0; // Virtual Channel Identification
    clcw.spare0 = 0; // Reserved Spare
    clcw.nrfaf  = 0; // No RF Avaliable Flag
    clcw.nblf   = 0; // No Bit Lock Flag
    clcw.lof    = 0; // Lock-Out Flag
    clcw.waitf  = 0; // Wait Flag
    clcw.rtf    = 0; // Retransmit Flag
    clcw.fbc    = 0; // FARM-B Counter
    clcw.spare1 = 0; // Reserved Spare
    clcw.rv     = 0; // Report Value

    // Initialize Frame Security Report
    report.cwt   = 1; // Control Word Type "0b1""
    report.fvn   = 4; // FSR Version "0b100""
    report.af    = 0; // Alarm Field
    report.bsnf  = 0; // Bad SN Flag
    report.bmacf = 0; // Bad MAC Flag
    report.bsaf  = 0; // Invalid SPI Flag
    report.lspi  = 0; // Last SPI Used
    report.snval = 0; // SN Value (LSB)

    return CRYPTO_LIB_SUCCESS;
}

/**
 * @brief Function: Crypto_Calc_CRC_Init_Table
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 7 (Management)
 */
int32_t Crypto_Calc_CRC_Init_Table(void)
{
    uint16_t     val;
    uint32_t     poly = 0xEDB88320;
    uint32_t     crc;
    unsigned int i;
    unsigned int j;

    // http://create.stephan-brumme.com/crc32/
    for (i = 0; i <= 0xFF; i++)
    {
        crc = i;
        for (j = 0; j < 8; j++)
        {
            crc = (crc >> 1) ^ (-(int)(crc & 1) & poly);
        }
        crc32Table[i] = crc;
    }

    // Code provided by ESA
    for (i = 0; i < 256; i++)
    {
        val = 0;
        if ((i & 1) != 0)
            val ^= 0x1021;
        if ((i & 2) != 0)
            val ^= 0x2042;
        if ((i & 4) != 0)
            val ^= 0x4084;
        if ((i & 8) != 0)
            val ^= 0x8108;
        if ((i & 16) != 0)
            val ^= 0x1231;
        if ((i & 32) != 0)
            val ^= 0x2462;
        if ((i & 64) != 0)
            val ^= 0x48C4;
        if ((i & 128) != 0)
            val ^= 0x9188;
        crc16Table[i] = val;
    }

    return CRYPTO_LIB_SUCCESS;
}
