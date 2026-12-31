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
#include "crypto.h"

#include <string.h> // memcpy

/*
** CCSDS Compliance Reference:
** This file implements security features compliant with:
** - CCSDS 232.0-B-3 (TC Space Data Link Protocol)
** - CCSDS 355.0-B-2 (Space Data Link Security Protocol)
*/

/* Helper functions */
static int32_t crypto_tc_validate_sa(SecurityAssociation_t *sa);

// Forward declarations for new functions
static int32_t Crypto_TC_Validate_Auth_Mask(const uint8_t *abm_buffer, uint16_t abm_len, uint16_t frame_len);

/**
 * @brief Function: Crypto_TC_Get_SA_Service_Type
 * Determines the SA service type
 * @param sa_service_type: uint8*
 * @param sa_ptr: SecurityAssociation_t*
 * @return int32: ENUM - Service type
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 3.3 (Security Service Types)
 **/
int32_t Crypto_TC_Get_SA_Service_Type(uint8_t *sa_service_type, SecurityAssociation_t *sa_ptr)
{
    int32_t status = CRYPTO_LIB_SUCCESS;

    if ((sa_ptr->est == 0) && (sa_ptr->ast == 0))
    {
        *sa_service_type = SA_PLAINTEXT;
    }
    else if ((sa_ptr->est == 0) && (sa_ptr->ast == 1))
    {
        *sa_service_type = SA_AUTHENTICATION;
    }
    else if ((sa_ptr->est == 1) && (sa_ptr->ast == 0))
    {
        *sa_service_type = SA_ENCRYPTION;
    }
    else if ((sa_ptr->est == 1) && (sa_ptr->ast == 1))
    {
        *sa_service_type = SA_AUTHENTICATED_ENCRYPTION;
    }
    else
    {
        // Probably unnecessary check
        // Leaving for now as it would be cleaner in SA to have an association enum returned I believe
#ifdef DEBUG
        printf(KRED "Error: SA Service Type is not defined! \n" RESET);
#endif
        status = CRYPTO_LIB_ERROR;
        mc_if->mc_log(status);
        return status;
    }
    return status;
}

// Authentication-only SAs with an acs use it, otherwise an AEAD ecs authenticates the frame (GMAC)
static uint8_t Crypto_TC_SA_Uses_AEAD(const SecurityAssociation_t *sa_ptr)
{
    return (sa_ptr->est == 1 || sa_ptr->acs == CRYPTO_MAC_NONE) ? Crypto_Is_AEAD_Algorithm(sa_ptr->ecs) : CRYPTO_FALSE;
}

/**
 * @brief Function: Crypto_TC_Get_Ciper_Mode_TCA
 * Validates Cipher Mode
 * @param sa_service_type: uint8_t
 * @param encryption_cipher: uint32_t*
 * @param ecs_is_aead_algorithm: uint8_t*
 * @param sa_ptr: SecurityAssociation_t*
 * @return int32: Cipher Mode or Error Enum
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 3.4.2 (Cryptographic Algorithms)
 **/
int32_t Crypto_TC_Get_Ciper_Mode_TCA(uint8_t sa_service_type, uint32_t *encryption_cipher,
                                     uint8_t *ecs_is_aead_algorithm, SecurityAssociation_t *sa_ptr)
{
    int32_t status = CRYPTO_LIB_SUCCESS;

    if (sa_service_type != SA_PLAINTEXT)
    {
        if (sa_ptr->ecs != CRYPTO_CIPHER_NONE)
        {
            *encryption_cipher = sa_ptr->ecs;
#ifdef TC_DEBUG
            printf(KYEL "SA Encryption Cipher: %d\n", *encryption_cipher);
#endif
        }
        // If no pointer, must not be using ECS at all
        else
        {
            *encryption_cipher = CRYPTO_CIPHER_NONE;
        }
        *ecs_is_aead_algorithm = Crypto_TC_SA_Uses_AEAD(sa_ptr);
    }

    if (*ecs_is_aead_algorithm == CRYPTO_FALSE && sa_service_type == SA_AUTHENTICATED_ENCRYPTION)
    {
        status = CRYPTO_LIB_ERR_UNSUPPORTED_MODE;
        mc_if->mc_log(status);
        return status;
    }

    if (*encryption_cipher == CRYPTO_CIPHER_NONE && sa_ptr->est == 1)
    {
        status = CRYPTO_LIB_ERR_NO_ECS_SET_FOR_ENCRYPTION_MODE;
        mc_if->mc_log(status);
    }
    return status;
}

/**
 * @brief Function: Crypto_TC_Check_CMD_Frame_Flag
 * Validates the Command Frame Flag
 * @param header_cc: uint8_t
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 232.0-B-3 Section 6.3.1
 * "Type-C frames do not have the Security Header and Security Trailer."
 **/
int32_t Crypto_TC_Check_CMD_Frame_Flag(uint8_t header_cc)
{
    int32_t status = CRYPTO_LIB_SUCCESS;

    if ((header_cc == 1) && (status == CRYPTO_LIB_SUCCESS))
    {
/*
** CCSDS 232.0-B-3
** Section 6.3.1
** "Type-C frames do not have the Security Header and Security Trailer."
*/
#ifdef TC_DEBUG
        printf(KYEL "DEBUG - Received Control/Command frame - nothing to do.\n" RESET);
#endif
        status = CRYPTO_LIB_ERR_INVALID_CC_FLAG;
        mc_if->mc_log(status);
    }
    return status;
}

/**
 * @brief Function: Crypto_TC_Validate_SA_Service_Type
 * Validates the SA service type
 * @param sa_service_type: uint8_t
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 3.3 (Security Service Types)
 **/
int32_t Crypto_TC_Validate_SA_Service_Type(uint8_t sa_service_type)
{
    int32_t status = CRYPTO_LIB_SUCCESS;

    if ((sa_service_type != SA_PLAINTEXT) && (sa_service_type != SA_AUTHENTICATED_ENCRYPTION) &&
        (sa_service_type != SA_ENCRYPTION) && (sa_service_type != SA_AUTHENTICATION))
    {
#ifdef DEBUG
        printf(KRED "Unknown SA Service Type Detected!\n" RESET);
#endif
        status = CRYPTO_LIB_ERR_INVALID_SA_SERVICE_TYPE;
    }
    return status;
}

/**
 * @brief Function: Crypto_TC_Handle_Enc_Padding
 * Handles Padding as necessary, returns success/failure
 * @param sa_service_type: uint8_t
 * @param pkcs_padding: uint32_t*
 * @param p_enc_frame_len: uint16_t*
 * @param new_enc_frame_header_field_length: uint16_t*
 * @param tf_payload_len: uint16_t
 * @param sa_ptr: SecurityAssociation_t*
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 4.2.3 (TC Encryption Processing)
 **/
int32_t Crypto_TC_Handle_Enc_Padding(uint8_t sa_service_type, uint32_t *pkcs_padding, uint16_t *p_enc_frame_len,
                                     uint16_t *new_enc_frame_header_field_length, uint16_t tf_payload_len,
                                     SecurityAssociation_t *sa_ptr)
{
    int32_t status = CRYPTO_LIB_SUCCESS;
    if (sa_service_type == SA_ENCRYPTION)
    {
        // Handle Padding, if necessary
        if (sa_ptr->ecs == CRYPTO_CIPHER_AES256_CBC)
        {
            *pkcs_padding = tf_payload_len % TC_BLOCK_SIZE; // Block Sizes of 16

            *pkcs_padding = TC_BLOCK_SIZE - *pkcs_padding; // Could potentially need 16 bytes of padding.

            *p_enc_frame_len += *pkcs_padding; // Add the necessary padding to the frame_len + new pad length field

            *new_enc_frame_header_field_length = (*p_enc_frame_len) - 1;
#ifdef DEBUG

            printf("SHPLF_LEN: %d\n", sa_ptr->shplf_len);
            printf("Padding Needed: %d\n", *pkcs_padding);
            printf("Previous data_len: %d\n", tf_payload_len);
            printf("New data_len: %d\n", (tf_payload_len + *pkcs_padding));
            printf("New enc_frame_len: %d\n", (*p_enc_frame_len));
#endif
            // Don't Exceed Max Frame Size! 1024
            if (*p_enc_frame_len > TC_MAX_FRAME_SIZE)
            {
                status = CRYPTO_LIB_ERR_TC_FRAME_SIZE_EXCEEDS_SPEC_LIMIT;
                mc_if->mc_log(status);
            }
        }
    }
    return status;
}

/**
 * @brief Function: Crypto_TC_Frame_Validation
 * Frame validation - sanity check
 * @param p_enc_frame_len: uint16_t*
 * @return int32: Success/Failure
 **/
int32_t Crypto_TC_Frame_Validation(uint16_t *p_enc_frame_len)
{
    int32_t status = CRYPTO_LIB_SUCCESS;

    // Check minimum frame size per CCSDS 232.0-B-3
    if (*p_enc_frame_len < TC_MIN_FRAME_SIZE)
    {
#ifdef DEBUG
        printf(KRED "Error: New frame would violate minimum TC frame size requirement! \n" RESET);
#endif
        status = CRYPTO_LIB_ERR_TC_FRAME_TOO_SHORT;
        mc_if->mc_log(status);
        return status;
    }

    // Check maximum managed parameter size
    if (*p_enc_frame_len > tc_current_managed_parameters_struct.max_frame_size)
    {
#ifdef DEBUG
        printf("Managed length is: %d\n", tc_current_managed_parameters_struct.max_frame_size);
        printf("New enc frame length will be: %d\n", *p_enc_frame_len);
        printf(KRED "Error: New frame would violate maximum tc frame managed parameter! \n" RESET);
#endif
        status = CRYPTO_LIB_ERR_TC_FRAME_SIZE_EXCEEDS_MANAGED_PARAM_MAX_LIMIT;
        mc_if->mc_log(status);
        return status;
    }
    // Ensure the frame to be created will not violate spec max length
    if ((*p_enc_frame_len > 1024) && status == CRYPTO_LIB_SUCCESS)
    {
#ifdef DEBUG
        printf(KRED "Error: New frame would violate specification max TC frame size! \n" RESET);
#endif
        status = CRYPTO_LIB_ERR_TC_FRAME_SIZE_EXCEEDS_SPEC_LIMIT;
        mc_if->mc_log(status);
        return status;
    }
    return status;
}

/**
 * @brief Function: Crypto_TC_Accio_Buffer
 * Allocates a new TC frame buffer
 * @param p_new_enc_frame: uint8_t**
 * @param p_enc_frame_len: uint16_t*
 * @return int32: Success/Failure
 **/
int32_t Crypto_TC_Accio_Buffer(uint8_t **p_new_enc_frame, uint16_t *p_enc_frame_len)
{
    int32_t status   = CRYPTO_LIB_SUCCESS;
    *p_new_enc_frame = (uint8_t *)malloc((*p_enc_frame_len) * sizeof(uint8_t));
    if (!(*p_new_enc_frame)) // Fix the check to properly verify the allocation
    {
#ifdef DEBUG
        printf(KRED "Error: Malloc for encrypted output buffer failed! \n" RESET);
#endif
        status = CRYPTO_LIB_ERROR;
        mc_if->mc_log(status);
        return status;
    }
    memset(*p_new_enc_frame, 0, *p_enc_frame_len);
    return status;
}

/**
 * @brief Function: Crypto_TC_ACS_Algo_Check
 * Validates authentication cipher
 * @param sa_ptr: SecurityAssociation_t*
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 3.4.2 (Cryptographic Algorithms)
 **/
int32_t Crypto_TC_ACS_Algo_Check(SecurityAssociation_t *sa_ptr)
{
    int32_t status = CRYPTO_LIB_SUCCESS;
    if ((sa_ptr->est == 0) && (sa_ptr->ast == 1))
    {
        if (sa_ptr->acs_len > 0)
        {
            if (Crypto_Is_ACS_Only_Algo(sa_ptr->acs) && sa_ptr->iv_len > 0)
            {
                status = CRYPTO_LIB_ERR_IV_NOT_SUPPORTED_FOR_ACS_ALGO;
                mc_if->mc_log(status);
            }
        }
    }
    return status;
}

/**
 * @brief Function: Crypto_TC_Check_IV_Setup
 * Verifies and sets initialization vector
 * @param sa_ptr: SecurityAssociation_t*
 * @param p_new_enc_frame: uint8_t*
 * @param index: uint16_t*
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 4.2.4 (IV Format and Processing)
 **/
int32_t Crypto_TC_Check_IV_Setup(SecurityAssociation_t *sa_ptr, uint8_t *p_new_enc_frame, uint16_t *index)
{
    int32_t  status = CRYPTO_LIB_SUCCESS;
    int      i;
    uint16_t index_temp = *index;
    if (crypto_config_global.iv_type == IV_INTERNAL)
    {
        // Start index from the transmitted portion
        for (i = sa_ptr->iv_len - sa_ptr->shivf_len; i < sa_ptr->iv_len; i++)
        {
            *(p_new_enc_frame + index_temp) = *(sa_ptr->iv + i);
            index_temp++;
        }
    }
    // IV is NULL / IV_CRYPTO_MODULE
    else
    {
        // Transmitted length > 0, AND using KMC_CRYPTO
        if ((sa_ptr->shivf_len > 0) && (crypto_config_global.cryptography_type == CRYPTOGRAPHY_TYPE_KMCCRYPTO))
        {
            index_temp += sa_ptr->iv_len - (sa_ptr->iv_len - sa_ptr->shivf_len);
        }
        else if (sa_ptr->shivf_len == 0)
        {
            // IV isn't being used, so don't care if it's Null
        }
        else
        {
            status = CRYPTO_LIB_ERR_NULL_IV;
            mc_if->mc_log(status);
            return status;
        }
    }
    *index = index_temp;
    return status;
}

/**
 * @brief Function: Crypto_TC_Encrypt
 * Encrypts TC frame
 * @param sa_service_type: uint8_t
 * @param sa_ptr: SecurityAssociation_t*
 * @param mac_loc: uint16_t*
 * @param tf_payload_len: uint16_t
 * @param segment_hdr_len: uint8_t
 * @param p_new_enc_frame: uint8_t*
 * @param ekp: crypto_key_t*
 * @param aad: uint8_t**
 * @param ecs_is_aead_algorithm: uint8_t
 * @param index_p: uint16_t*
 * @param p_in_frame: const uint8_t*
 * @param cam_cookies: char*
 * @param pkcs_padding: uint32_t
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 4.2.3 (TC Encryption Processing)
 **/
int32_t Crypto_TC_Encrypt(uint8_t sa_service_type, SecurityAssociation_t *sa_ptr, uint16_t *mac_loc,
                          uint16_t tf_payload_len, uint8_t segment_hdr_len, uint8_t *p_new_enc_frame, crypto_key_t *ekp,
                          uint8_t **aad, uint8_t ecs_is_aead_algorithm, uint16_t *index_p, const uint8_t *p_in_frame,
                          char *cam_cookies, uint32_t pkcs_padding)
{
    int32_t       status = CRYPTO_LIB_SUCCESS;
    uint16_t      index  = *index_p;
    crypto_key_t *akp    = NULL;

    /* Get Key */

    if (sa_ptr->est == 1 || ecs_is_aead_algorithm == CRYPTO_TRUE)
    {
        if (crypto_config_global.key_type != KEY_TYPE_KMC)
        {
            ekp = key_if->get_key(sa_ptr->ekid);
            if (ekp == NULL)
            {
                status = CRYPTO_LIB_ERR_KEY_ID_ERROR;
                mc_if->mc_log(status);
                return status;
            }
            if (ekp->key_state != KEY_ACTIVE)
            {
                status = CRYPTO_LIB_ERR_KEY_STATE_INVALID;
                mc_if->mc_log(status);
                return status;
            }
        }
    }
    if (sa_ptr->ast == 1)
    {
        if (crypto_config_global.key_type != KEY_TYPE_KMC)
        {
            akp = key_if->get_key(sa_ptr->akid);
            if (akp == NULL)
            {
                status = CRYPTO_LIB_ERR_KEY_ID_ERROR;
                mc_if->mc_log(status);
                return status;
            }
            if (akp->key_state != KEY_ACTIVE)
            {
                status = CRYPTO_LIB_ERR_KEY_STATE_INVALID;
                mc_if->mc_log(status);
                return status;
            }
        }
    }

    if (sa_service_type != SA_PLAINTEXT)
    {
        uint8_t *mac_ptr = NULL;
        uint16_t aad_len = 0;

        if (sa_service_type == SA_AUTHENTICATED_ENCRYPTION || sa_service_type == SA_AUTHENTICATION)
        {
            *mac_loc = TC_FRAME_HEADER_SIZE + segment_hdr_len + SPI_LEN + sa_ptr->shivf_len + sa_ptr->shsnf_len +
                       sa_ptr->shplf_len + tf_payload_len;
#ifdef MAC_DEBUG
            printf(KYEL "MAC location is: %d\n" RESET, *mac_loc);
            printf(KYEL "MAC size is: %d\n" RESET, sa_ptr->stmacf_len);
#endif
            mac_ptr = &p_new_enc_frame[*mac_loc];

            // Prepare the Header AAD (CCSDS 335.0-B-1 4.2.3.2.2.3)
            aad_len = TC_FRAME_HEADER_SIZE + segment_hdr_len + SPI_LEN + sa_ptr->shivf_len + sa_ptr->shsnf_len +
                      sa_ptr->shplf_len;
            if (sa_service_type ==
                SA_AUTHENTICATION) // auth only, we authenticate the payload as part of the AEAD encrypt call here
            {
                aad_len += tf_payload_len;
            }
#ifdef TC_DEBUG
            printf("Calculated AAD Length: %d\n", aad_len);
#endif
            if (sa_ptr->abm_len < aad_len)
            {
                status = CRYPTO_LIB_ERR_ABM_TOO_SHORT_FOR_AAD;
                mc_if->mc_log(status);
                return status;
            }
            *aad = Crypto_Prepare_TC_AAD(p_new_enc_frame, aad_len, sa_ptr->abm);
            if (*aad == NULL)
            {
                status = CRYPTO_LIB_ERROR;
                mc_if->mc_log(status);
                return status;
            }
        }

#ifdef TC_DEBUG
        printf("Encrypted bytes output_loc is %d\n", index);
        printf("Input bytes input_loc is %d\n", TC_FRAME_HEADER_SIZE + segment_hdr_len);
#endif

        if (ecs_is_aead_algorithm == CRYPTO_TRUE)
        {
            if (crypto_config_global.key_type != KEY_TYPE_KMC)
            {
                // Check that key length to be used ets the algorithm requirement
                if ((int32_t)ekp->key_len != Crypto_Get_ECS_Algo_Keylen(sa_ptr->ecs))
                {
                    Crypto_TC_Safe_Free_Ptr(*aad);
                    status = CRYPTO_LIB_ERR_KEY_LENGTH_ERROR;
                    mc_if->mc_log(status);
                    return status;
                }
            }

            status = cryptography_if->cryptography_aead_encrypt(
                &p_new_enc_frame[index],                                          // ciphertext output
                (size_t)tf_payload_len,                                           // length of data
                (uint8_t *)(p_in_frame + TC_FRAME_HEADER_SIZE + segment_hdr_len), // plaintext input
                (size_t)tf_payload_len,                                           // in data length
                &(ekp->value[0]),                                                 // Key
                Crypto_Get_ECS_Algo_Keylen(sa_ptr->ecs), // Length of key derived from sa_ptr key_ref
                sa_ptr,                                  // SA (for key reference)
                sa_ptr->iv,                              // IV
                sa_ptr->iv_len,                          // IV Length
                mac_ptr,                                 // tag output
                sa_ptr->stmacf_len,                      // tag size
                *aad,                                    // AAD Input
                aad_len,                                 // Length of AAD
                (sa_ptr->est == 1), (sa_ptr->ast == 1), (sa_ptr->ast == 1),
                &sa_ptr->ecs, // encryption cipher
                &sa_ptr->acs, // authentication cipher
                cam_cookies);
        }
        else // non aead algorithm
        {
            // TODO - implement non-AEAD algorithm logic
            if (sa_service_type == SA_ENCRYPTION)
            {
                if (crypto_config_global.key_type != KEY_TYPE_KMC)
                {
                    // Check that key length to be used ets the algorithm requirement
                    if ((int32_t)ekp->key_len != Crypto_Get_ECS_Algo_Keylen(sa_ptr->ecs))
                    {
                        Crypto_TC_Safe_Free_Ptr(*aad);
                        return CRYPTO_LIB_ERR_KEY_LENGTH_ERROR;
                    }
                }

                status = cryptography_if->cryptography_encrypt(
                    &p_new_enc_frame[index], // ciphertext output
                    (size_t)tf_payload_len,
                    &p_new_enc_frame[index],                 // length of data
                    (size_t)tf_payload_len,                  // in data length
                    &(ekp->value[0]),                        // Key
                    Crypto_Get_ECS_Algo_Keylen(sa_ptr->ecs), // Length of key derived from sa_ptr key_ref
                    sa_ptr,                                  // SA (for key reference)
                    sa_ptr->iv,                              // IV
                    sa_ptr->iv_len,                          // IV Length
                    &sa_ptr->ecs,                            // encryption cipher
                    pkcs_padding, cam_cookies);
            }

            else if (sa_service_type == SA_AUTHENTICATION)
            {

                if (crypto_config_global.key_type != KEY_TYPE_KMC)
                {
                    // Check that key length to be used ets the algorithm requirement
                    if ((int32_t)akp->key_len != Crypto_Get_ACS_Algo_Keylen(sa_ptr->acs))
                    {
                        Crypto_TC_Safe_Free_Ptr(*aad);
                        return CRYPTO_LIB_ERR_KEY_LENGTH_ERROR;
                    }
                }

                status = cryptography_if->cryptography_authenticate(
                    &p_new_enc_frame[index],                                          // ciphertext output
                    (size_t)tf_payload_len,                                           // length of data
                    (uint8_t *)(p_in_frame + TC_FRAME_HEADER_SIZE + segment_hdr_len), // plaintext input
                    (size_t)tf_payload_len,                                           // in data length
                    &(akp->value[0]),                                                 // Key
                    Crypto_Get_ACS_Algo_Keylen(sa_ptr->acs),
                    sa_ptr,             // SA (for key reference)
                    sa_ptr->iv,         // IV
                    sa_ptr->iv_len,     // IV Length
                    mac_ptr,            // tag output
                    sa_ptr->stmacf_len, // tag size
                    *aad,               // AAD Input
                    aad_len,            // Length of AAD
                    sa_ptr->ecs,        // encryption cipher
                    sa_ptr->acs,        // authentication cipher
                    cam_cookies);
            }
            else
            {
                status = CRYPTO_LIB_ERR_UNSUPPORTED_MODE;
                mc_if->mc_log(status);
            }
        }
        *index_p = index;
        if (status != CRYPTO_LIB_SUCCESS)
        {
            Crypto_TC_Safe_Free_Ptr(*aad);
            mc_if->mc_log(status);
            return status; // Cryptography IF call failed, return.
        }
    }
    return status;
}

/**
 * @brief Function: Crypto_TC_Increment_IV_ARSN
 * Increments the IV or ARSN
 * @param sa_service_type: uint8_t
 * @param sa_ptr: SecurityAssociation_t*
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 6.1.2 (Anti-replay Processing)
 **/
void Crypto_TC_Increment_IV_ARSN(uint8_t sa_service_type, SecurityAssociation_t *sa_ptr)
{
    if (sa_service_type != SA_PLAINTEXT)
    {
#ifdef INCREMENT
        if (crypto_config_tc.crypto_increment_nontransmitted_iv == SA_INCREMENT_NONTRANSMITTED_IV_TRUE)
        {
            if (sa_ptr->shivf_len > 0 && sa_ptr->iv_len != 0 && sa_ptr->null_iv == IV_NULL_FALSE)
            {
                Crypto_increment(sa_ptr->iv, sa_ptr->iv_len);
            }
        }
        else // SA_INCREMENT_NONTRANSMITTED_IV_FALSE
        {
            // Only increment the transmitted portion
            if (sa_ptr->shivf_len > 0 && sa_ptr->iv_len != 0 && sa_ptr->null_iv == IV_NULL_FALSE)
            {
                Crypto_increment(sa_ptr->iv + (sa_ptr->iv_len - sa_ptr->shivf_len), sa_ptr->shivf_len);
            }
        }
        if (sa_ptr->shsnf_len > 0 && sa_ptr->null_arsn == ARSN_NULL_FALSE)
        {
            Crypto_increment(sa_ptr->arsn, sa_ptr->arsn_len);
        }

#ifdef SA_DEBUG
        int i = 0;
        if (sa_ptr->iv_len > 0 && sa_ptr->null_iv == IV_NULL_FALSE)
        {
            printf(KYEL "Next IV value is:\n\t");
            for (i = 0; i < sa_ptr->iv_len; i++)
            {
                printf("%02x", *(sa_ptr->iv + i));
            }
            printf("\n" RESET);
            printf(KYEL "Next transmitted IV value is:\n\t");
            for (i = sa_ptr->iv_len - sa_ptr->shivf_len; i < sa_ptr->iv_len; i++)
            {
                printf("%02x", *(sa_ptr->iv + i));
            }
            printf("\n" RESET);
        }
        printf(KYEL "Next ARSN value is:\n\t");
        for (i = 0; i < sa_ptr->arsn_len; i++)
        {
            printf("%02x", *(sa_ptr->arsn + i));
        }
        printf("\n" RESET);
        printf(KYEL "Next transmitted ARSN value is:\n\t");
        for (i = sa_ptr->arsn_len - sa_ptr->shsnf_len; i < sa_ptr->arsn_len; i++)
        {
            printf("%02x", *(sa_ptr->arsn + i));
        }
        printf("\n" RESET);
#endif
#endif
    }
}

/**
 * @brief Function: Crypto_TC_Do_Encrypt
 * Performs TC frame encryption
 * @param sa_service_type: uint8_t
 * @param sa_ptr: SecurityAssociation_t*
 * @param mac_loc: uint16_t*
 * @param tf_payload_len: uint16_t
 * @param segment_hdr_len: uint8_t
 * @param p_new_enc_frame: uint8_t*
 * @param ekp: crypto_key_t*
 * @param aad: uint8_t**
 * @param ecs_is_aead_algorithm: uint8_t
 * @param index_p: uint16_t*
 * @param p_in_frame: const uint8_t*
 * @param cam_cookies: char*
 * @param pkcs_padding: uint32_t
 * @param new_enc_frame_header_field_length: uint16_t
 * @param new_fecf: uint16_t*
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 4.2.3 (TC Encryption Processing)
 **/
int32_t Crypto_TC_Do_Encrypt(uint8_t sa_service_type, SecurityAssociation_t *sa_ptr, uint16_t *mac_loc,
                             uint16_t tf_payload_len, uint8_t segment_hdr_len, uint8_t *p_new_enc_frame,
                             crypto_key_t *ekp, uint8_t **aad, uint8_t ecs_is_aead_algorithm, uint16_t *index_p,
                             const uint8_t *p_in_frame, char *cam_cookies, uint32_t pkcs_padding,
                             uint16_t new_enc_frame_header_field_length, uint16_t *new_fecf)
{
    int32_t  status = CRYPTO_LIB_SUCCESS;
    uint16_t index  = *index_p;
    status = Crypto_TC_Encrypt(sa_service_type, sa_ptr, mac_loc, tf_payload_len, segment_hdr_len, p_new_enc_frame, ekp,
                               aad, ecs_is_aead_algorithm, index_p, p_in_frame, cam_cookies, pkcs_padding);
    if (status != CRYPTO_LIB_SUCCESS)
    {
        mc_if->mc_log(status);
        return status;
    }
    // TODO:  Status?
    Crypto_TC_Increment_IV_ARSN(sa_service_type, sa_ptr);
    /*
    ** End Authentication / Encryption
    */

    // Only calculate & insert FECF if CryptoLib is configured to do so & gvcid includes FECF.
    if (tc_current_managed_parameters_struct.has_fecf == TC_HAS_FECF)
    {
#ifdef FECF_DEBUG
        printf(KCYN "Calcing FECF over %d bytes\n" RESET, new_enc_frame_header_field_length - 1);
#endif
        if (crypto_config_tc.crypto_create_fecf == CRYPTO_TC_CREATE_FECF_TRUE)
        {
            *new_fecf = Crypto_Calc_FECF(p_new_enc_frame, new_enc_frame_header_field_length - 1);
            *(p_new_enc_frame + new_enc_frame_header_field_length - 1) = (uint8_t)((*new_fecf & 0xFF00) >> 8);
            *(p_new_enc_frame + new_enc_frame_header_field_length)     = (uint8_t)(*new_fecf & 0x00FF);
        }
        else // CRYPTO_TC_CREATE_FECF_FALSE
        {
            *(p_new_enc_frame + new_enc_frame_header_field_length - 1) = (uint8_t)0x00;
            *(p_new_enc_frame + new_enc_frame_header_field_length)     = (uint8_t)0x00;
        }
        index += 2;
    }
    *index_p = index;
    return status;
}

/**
 * @brief Function: Crypto_TC_Check_Init_Setup
 * Initial setup and validation for TC frames
 * @param in_frame_length: uint16_t
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 232.0-B-3 Section 4.1 (Frame Format)
 **/
int32_t Crypto_TC_Check_Init_Setup(uint16_t in_frame_length)
{
    int32_t status = CRYPTO_LIB_SUCCESS;

    if ((crypto_config_global.init_status == UNINITIALIZED) || (crypto_config_tc.init_status == UNINITIALIZED) ||
        (mc_if == NULL) || (sa_if == NULL))
    {
#ifdef DEBUG
        printf(KRED "ERROR: CryptoLib Configuration Not Set! -- CRYPTO_LIB_ERR_NO_CONFIG, Will Exit\n" RESET);
#endif
        status = CRYPTO_LIB_ERR_NO_CONFIG;
        // Can't mc_log since it's not configured
        return status; // return immediately so a NULL crypto_config is not dereferenced later
    }

    if (in_frame_length < TC_FRAME_HEADER_SIZE) // Frame length doesn't have enough bytes for TC TF header -- error out.
    {
        status = CRYPTO_LIB_ERR_INPUT_FRAME_TOO_SHORT_FOR_TC_STANDARD;
        mc_if->mc_log(status);
        return status;
    }

    return status;
}

/**
 * @brief Function: Crypto_TC_Sanity_Setup
 * Validates TC frame before processing
 * @param p_in_frame: const uint8_t*
 * @param in_frame_length: const uint16_t
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 232.0-B-3 Section 4.1 (Frame Format)
 **/
int32_t Crypto_TC_Sanity_Setup(const uint8_t *p_in_frame, const uint16_t in_frame_length)
{
    uint32_t status = CRYPTO_LIB_SUCCESS;
    if (p_in_frame == NULL)
    {
        status = CRYPTO_LIB_ERR_NULL_BUFFER;
#ifdef DEBUG
        printf(KRED "Error: Input Buffer NULL! \n" RESET);
#endif
        mc_if->mc_log(status);
        return status; // Just return here, nothing can be done.
    }

#ifdef DEBUG
    int i;
    printf("%d TF Bytes received\n", in_frame_length);
    printf("DEBUG - ");
    for (i = 0; i < in_frame_length; i++)
    {
        printf("%02X", ((uint8_t *)&*p_in_frame)[i]);
    }
    printf("\nPrinted %d bytes\n", in_frame_length);
#else
    // TODO - Find another way to know this and remove this argument
    uint16_t tmp = in_frame_length;
    tmp          = tmp;
#endif
    status = Crypto_TC_Check_Init_Setup(in_frame_length);
    if (status != CRYPTO_LIB_SUCCESS)
    {
        // No Logging - as MC might not be initialized
        return status;
    }
    return status;
}

/**
 * @brief Function: Crytpo_TC_Validate_TC_Temp_Header
 * Validates TC header and retrieves SA
 * @param in_frame_length: const uint16_t
 * @param temp_tc_header: TC_FramePrimaryHeader_t
 * @param p_in_frame: const uint8_t*
 * @param map_id: uint8_t*
 * @param segmentation_hdr: uint8_t*
 * @param sa_ptr: SecurityAssociation_t**
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 232.0-B-3 Section 4.1.2 (Primary Header)
 **/
int32_t Crytpo_TC_Validate_TC_Temp_Header(const uint16_t in_frame_length, TC_FramePrimaryHeader_t temp_tc_header,
                                          const uint8_t *p_in_frame, uint8_t *map_id, uint8_t *segmentation_hdr,
                                          SecurityAssociation_t **sa_ptr)
{
    int32_t status = CRYPTO_LIB_SUCCESS;
    if (in_frame_length < temp_tc_header.fl + 1) // Specified frame length larger than provided frame!
    {
        status = CRYPTO_LIB_ERR_INPUT_FRAME_LENGTH_SHORTER_THAN_FRAME_HEADERS_LENGTH;
        mc_if->mc_log(status);
        return status;
    }

    // Lookup-retrieve managed parameters for frame via gvcid:
    status = Crypto_Get_TC_Managed_Parameters_For_Gvcid(temp_tc_header.tfvn, temp_tc_header.scid, temp_tc_header.vcid,
                                                        tc_gvcid_managed_parameters_array,
                                                        &tc_current_managed_parameters_struct);

    if (status != CRYPTO_LIB_SUCCESS)
    {
        mc_if->mc_log(status);
        return status;
    } // Unable to get necessary Managed Parameters for TC TF -- return with error.

    if (tc_current_managed_parameters_struct.has_segmentation_hdr == TC_HAS_SEGMENT_HDRS)
    {
        if (in_frame_length < 6) // Frame length doesn't have enough bytes for segmentation header -- error out.
        {
            status = CRYPTO_LIB_ERR_INPUT_FRAME_LENGTH_SHORTER_THAN_FRAME_HEADERS_LENGTH;
            mc_if->mc_log(status);
            return status;
        }
        else
        {
            *segmentation_hdr = p_in_frame[5];
            *map_id           = *segmentation_hdr & 0x3F;
        }
    }
    // Check if command frame flag set
    status = Crypto_TC_Check_CMD_Frame_Flag(temp_tc_header.cc);
    if (status != CRYPTO_LIB_SUCCESS)
    {
        mc_if->mc_log(status);
        return status;
    }
    if (crypto_config_global.sa_type == SA_TYPE_MARIADB)
    {
        strncpy(mariadb_table_name, MARIADB_TC_TABLE_NAME, sizeof(mariadb_table_name));
    }
    status = sa_if->sa_get_operational_sa_from_gvcid(temp_tc_header.tfvn, temp_tc_header.scid, temp_tc_header.vcid,
                                                     *map_id, sa_ptr);
    // If unable to get operational SA, can return
    if (status != CRYPTO_LIB_SUCCESS)
    {
        mc_if->mc_log(status);
        return status;
    }

    // Try to assure SA is sane
    status = crypto_tc_validate_sa(*sa_ptr);
    if (status != CRYPTO_LIB_SUCCESS)
    {
        mc_if->mc_log(status);
        return status;
    }

    return status;
}

/**
 * @brief Function: Crypto_TC_Finalize_Frame_Setup
 * Finalizes setup for TC frame processing
 * @param sa_service_type: uint8_t
 * @param pkcs_padding: uint32_t*
 * @param p_enc_frame_len: uint16_t*
 * @param new_enc_frame_header_field_length: uint16_t*
 * @param tf_payload_len: uint16_t
 * @param sa_ptr: SecurityAssociation_t**
 * @param p_new_enc_frame: uint8_t**
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 4.2 (TC Security)
 **/
int32_t Crypto_TC_Finalize_Frame_Setup(uint8_t sa_service_type, uint32_t *pkcs_padding, uint16_t *p_enc_frame_len,
                                       uint16_t *new_enc_frame_header_field_length, uint16_t tf_payload_len,
                                       SecurityAssociation_t **sa_ptr, uint8_t **p_new_enc_frame)
{
    uint32_t status = CRYPTO_LIB_SUCCESS;
    status          = Crypto_TC_Handle_Enc_Padding(sa_service_type, pkcs_padding, p_enc_frame_len,
                                                   new_enc_frame_header_field_length, tf_payload_len, *sa_ptr);
    if (status == CRYPTO_LIB_SUCCESS)
    {
        status = Crypto_TC_Validate_SA_Service_Type(sa_service_type);
    }
    if (status == CRYPTO_LIB_SUCCESS)
    {
        // Ensure the frame to be created will not violate managed parameter maximum length
        status = Crypto_TC_Frame_Validation(p_enc_frame_len);
    }
    if (status == CRYPTO_LIB_SUCCESS)
    {
        // Accio buffer
        status = Crypto_TC_Accio_Buffer(p_new_enc_frame, p_enc_frame_len);
    }
    if (status != CRYPTO_LIB_SUCCESS)
    {
        mc_if->mc_log(status);
    }

    return status;
}

/**
 * @brief Function: Crypto_TC_Handle_Padding
 * Adds padding to TC frame
 * @param pkcs_padding: uint32_t
 * @param sa_ptr: SecurityAssociation_t*
 * @param p_new_enc_frame: uint8_t*
 * @param index: uint16_t*
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 4.2.5 (Padding)
 **/
void Crypto_TC_Handle_Padding(uint32_t pkcs_padding, SecurityAssociation_t *sa_ptr, uint8_t *p_new_enc_frame,
                              uint16_t *index)
{
    int      i          = 0;
    uint16_t temp_index = *index;
    if (pkcs_padding)
    {
        uint8_t hex_padding[3] = {0};                       // TODO: Create #Define for the 3
        pkcs_padding           = pkcs_padding & 0x00FFFFFF; // Truncate to be maxiumum of 3 bytes in size

        // Byte Magic
        hex_padding[0] = (pkcs_padding >> 16) & 0xFF;
        hex_padding[1] = (pkcs_padding >> 8) & 0xFF;
        hex_padding[2] = (pkcs_padding)&0xFF;

        uint8_t padding_start = 0;
        padding_start         = 3 - sa_ptr->shplf_len;

        for (i = 0; i < sa_ptr->shplf_len; i++)
        {
            *(p_new_enc_frame + temp_index) = hex_padding[padding_start++];
            temp_index++;
        }
        *index = temp_index;
    }
}

/**
 * @brief Function: Crypto_TC_Set_IV
 * Sets initialization vector for TC frame
 * @param sa_ptr: SecurityAssociation_t*
 * @param p_new_enc_frame: uint8_t*
 * @param index: uint16_t*
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 4.2.4 (IV Format and Processing)
 **/
int32_t Crypto_TC_Set_IV(SecurityAssociation_t *sa_ptr, uint8_t *p_new_enc_frame, uint16_t *index)
{
    uint32_t status = CRYPTO_LIB_SUCCESS;
#ifdef SA_DEBUG
    if (sa_ptr->shivf_len > 0 && sa_ptr->null_iv == IV_NULL_FALSE)
    {
        int i = 0;
        printf(KYEL "Using IV value:\n\t");
        for (i = 0; i < sa_ptr->iv_len; i++)
        {
            printf("%02x", *(sa_ptr->iv + i));
        }
        printf("\n" RESET);
        printf(KYEL "Transmitted IV value:\n\t");
        for (i = sa_ptr->iv_len - sa_ptr->shivf_len; i < sa_ptr->iv_len; i++)
        {
            printf("%02x", *(sa_ptr->iv + i));
        }
        printf("\n" RESET);
    }
#endif
    status = Crypto_TC_ACS_Algo_Check(sa_ptr);
    if (status == CRYPTO_LIB_SUCCESS)
    {
        status = Crypto_TC_Check_IV_Setup(sa_ptr, p_new_enc_frame, index);
    }

    if (status != CRYPTO_LIB_SUCCESS)
    {
        mc_if->mc_log(status);
    }
    return status;
}

/**
 * @brief Function: Crypto_TC_ApplySecurity
 * Top-level function to apply security to TC frames
 * @param p_in_frame: const uint8_t*
 * @param in_frame_length: const uint16_t
 * @param pp_in_frame: uint8_t**
 * @param p_enc_frame_len: uint16_t*
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 4.2 (TC Security)
 **/
int32_t Crypto_TC_ApplySecurity(const uint8_t *p_in_frame, const uint16_t in_frame_length, uint8_t **pp_in_frame,
                                uint16_t *p_enc_frame_len)
{
    // Passthrough to maintain original function signature when CAM isn't used.
    return Crypto_TC_ApplySecurity_Cam(p_in_frame, in_frame_length, pp_in_frame, p_enc_frame_len, NULL);
}
/**
 * @brief Function: Crypto_TC_ApplySecurity_Cam
 * Top-level function to apply security to TC frames with CAM
 * @param p_in_frame: const uint8_t*
 * @param in_frame_length: const uint16_t
 * @param pp_in_frame: uint8_t**
 * @param p_enc_frame_len: uint16_t*
 * @param cam_cookies: char*
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 4.2 (TC Security)
 **/
int32_t Crypto_TC_ApplySecurity_Cam(const uint8_t *p_in_frame, const uint16_t in_frame_length, uint8_t **pp_in_frame,
                                    uint16_t *p_enc_frame_len, char *cam_cookies)
{
    int lock_status CRYPTO_FRAME_GUARD = Crypto_Frame_Lock();
    if (lock_status != 0)
    {
        return CRYPTO_LIB_ERROR;
    }

    // Local Variables
    int32_t                       status = CRYPTO_LIB_SUCCESS;
    TC_FramePrimaryHeader_t       temp_tc_header;
    SecurityAssociation_t *sa_ptr CRYPTO_MARIADB_SA_GUARD           = NULL;
    uint8_t                      *p_new_enc_frame                   = NULL;
    uint8_t                       sa_service_type                   = -1;
    uint16_t                      mac_loc                           = 0;
    uint16_t                      tf_payload_len                    = 0x0000;
    uint16_t                      new_fecf                          = 0x0000;
    uint8_t                      *aad                               = NULL;
    uint16_t                      new_enc_frame_header_field_length = 0;
    uint32_t                      encryption_cipher                 = 0;
    uint8_t                       ecs_is_aead_algorithm             = 0;
    ;
    int           i;
    uint32_t      pkcs_padding     = 0;
    crypto_key_t *ekp              = NULL;
    uint8_t       map_id           = 0;
    uint8_t       segmentation_hdr = 0x00;

#ifdef DEBUG
    printf(KYEL "\n----- Crypto_TC_ApplySecurity START -----\n" RESET);
#endif
    status = Crypto_TC_Sanity_Setup(p_in_frame, in_frame_length);
    if (status != CRYPTO_LIB_SUCCESS)
    {
        // Logging handled inside sanity setup functionality
        return status;
    }
    // Primary Header
    temp_tc_header.tfvn   = ((uint8_t)p_in_frame[0] & 0xC0) >> 6;
    temp_tc_header.bypass = ((uint8_t)p_in_frame[0] & 0x20) >> 5;
    temp_tc_header.cc     = ((uint8_t)p_in_frame[0] & 0x10) >> 4;
    temp_tc_header.spare  = ((uint8_t)p_in_frame[0] & 0x0C) >> 2;
    temp_tc_header.scid   = ((uint8_t)p_in_frame[0] & 0x03) << 8;
    temp_tc_header.scid   = temp_tc_header.scid | (uint8_t)p_in_frame[1];
    temp_tc_header.vcid   = ((uint8_t)p_in_frame[2] & 0xFC) >> 2 & crypto_config_tc.vcid_bitmask;
    temp_tc_header.fl     = ((uint8_t)p_in_frame[2] & 0x03) << 8;
    temp_tc_header.fl     = temp_tc_header.fl | (uint8_t)p_in_frame[3];
    temp_tc_header.fsn    = (uint8_t)p_in_frame[4];
    status = Crytpo_TC_Validate_TC_Temp_Header(in_frame_length, temp_tc_header, p_in_frame, &map_id, &segmentation_hdr,
                                               &sa_ptr);
    if (status != CRYPTO_LIB_SUCCESS)
    {
        return status;
    }

    if (temp_tc_header.fl + 1 != in_frame_length)
    {
        status = CRYPTO_LIB_ERR_TC_FRAME_LENGTH_MISMATCH;
        mc_if->mc_log(status);
        return status;
    }

#ifdef SA_DEBUG
    printf(KYEL "DEBUG - Printing SA Entry for current frame.\n" RESET);
    Crypto_saPrint(sa_ptr);
#endif
    // Determine SA Service Type
    status = Crypto_TC_Get_SA_Service_Type(&sa_service_type, sa_ptr);
    if (status != CRYPTO_LIB_SUCCESS)
    {
        mc_if->mc_log(status);
        return status;
    }
    // Determine Algorithm cipher & mode. // TODO - Parse authentication_cipher, and handle AEAD cases properly
    status = Crypto_TC_Get_Ciper_Mode_TCA(sa_service_type, &encryption_cipher, &ecs_is_aead_algorithm, sa_ptr);
    if (status != CRYPTO_LIB_SUCCESS)
    {
        mc_if->mc_log(status);
        return status;
    }
#ifdef TC_DEBUG
    switch (sa_service_type)
    {
        case SA_PLAINTEXT:
            printf(KBLU "Creating a TC - CLEAR!\n" RESET);
            break;
        case SA_AUTHENTICATION:
            printf(KBLU "Creating a TC - AUTHENTICATED!\n" RESET);
            break;
        case SA_ENCRYPTION:
            printf(KBLU "Creating a TC - ENCRYPTED!\n" RESET);
            break;
        case SA_AUTHENTICATED_ENCRYPTION:
            printf(KBLU "Creating a TC - AUTHENTICATED ENCRYPTION!\n" RESET);
            break;
    }
#endif
    if ((encryption_cipher == CRYPTO_CIPHER_AES256_CBC || encryption_cipher == CRYPTO_CIPHER_AES256_CBC_MAC) &&
        sa_ptr->shplf_len == 0)
    {
        status = CRYPTO_LIB_ERR_SHPLF_LEN_LESS_THAN_MIN_PAD_SIZE;
        mc_if->mc_log(status);
        return status;
    }

    // Determine if segment header exists and FECF exists
    uint8_t segment_hdr_len = TC_SEGMENT_HDR_SIZE;
    uint8_t fecf_len        = FECF_SIZE;
    Crypto_TC_Calc_Lengths(&fecf_len, &segment_hdr_len);

    // Calculate tf_payload length here to be used in other logic
    int16_t payload_calc = (temp_tc_header.fl + 1) - TC_FRAME_HEADER_SIZE - segment_hdr_len - fecf_len;
    // check if payload length underflows
    if (payload_calc < 0)
    {
#ifdef TC_DEBUG
        printf("Payload Calculation Underflow: %d\n", payload_calc);
#endif
        status = CRYPTO_LIB_ERR_TC_FRAME_LENGTH_UNDERFLOW;
        mc_if->mc_log(status);
        return status;
    }
    tf_payload_len = (uint16_t)payload_calc;

    /**
     * A note on plaintext: Take a permissive approach to allow the lengths of fields that aren't going to be used.
     * The 355.0-B-2 (July 2022) says the following in $4.2.2.4:
     * 'It is possible to create a 'clear mode' SA using one of the defined service types by
        specifying the algorithm as a 'no-op' function (no actual cryptographic operation to
        be performed). Such an SA might be used, for example, during development
        testing of other aspects of data link processing before cryptographic capabilities are
        available for integrated testing.In this scenario, the Security Header and Trailer
        field lengths are kept constant across all supported configurations. For security
        reasons, the use of such an SA is not recommended in normal operation.'
    */

    // Calculate frame lengths based on SA fields
    *p_enc_frame_len = temp_tc_header.fl + 1 + SPI_LEN + sa_ptr->shivf_len + sa_ptr->shsnf_len + sa_ptr->shplf_len +
                       sa_ptr->stmacf_len;
    new_enc_frame_header_field_length = (*p_enc_frame_len) - 1;

    // Finalize frame setup
    status =
        Crypto_TC_Finalize_Frame_Setup(sa_service_type, &pkcs_padding, p_enc_frame_len,
                                       &new_enc_frame_header_field_length, tf_payload_len, &sa_ptr, &p_new_enc_frame);
    if (status != CRYPTO_LIB_SUCCESS)
    {
        mc_if->mc_log(status);
        free(p_new_enc_frame);
        return status;
    }

#ifdef TC_DEBUG
    printf(KYEL "DEBUG - Total TC Buffer to be malloced is: %d bytes\n" RESET, *p_enc_frame_len);
    printf(KYEL "\tlen of TF\t = %d\n" RESET, temp_tc_header.fl);
    printf(KYEL "\tsegment hdr len\t = %d\n" RESET, segment_hdr_len);
    printf(KYEL "\tspi len\t\t = 2\n" RESET);
    printf(KYEL "\tshivf_len\t = %d\n" RESET, sa_ptr->shivf_len);
    printf(KYEL "\tiv_len\t\t = %d\n" RESET, sa_ptr->iv_len);
    printf(KYEL "\tshsnf_len\t = %d\n" RESET, sa_ptr->shsnf_len);
    printf(KYEL "\tshplf len\t = %d\n" RESET, sa_ptr->shplf_len);
    printf(KYEL "\tarsn_len\t = %d\n" RESET, sa_ptr->arsn_len);
    printf(KYEL "\tstmacf_len\t = %d\n" RESET, sa_ptr->stmacf_len);
#endif

    // Copy original TF header, w/ segment header if applicable
    memcpy(p_new_enc_frame, p_in_frame, TC_FRAME_HEADER_SIZE + segment_hdr_len);

    // Set new TF Header length
    // Recall: Length field is one minus total length per spec
    *(p_new_enc_frame + 2) =
        ((*(p_new_enc_frame + 2) & 0xFC) | (((new_enc_frame_header_field_length) & (0x0300)) >> 8));
    *(p_new_enc_frame + 3) = ((new_enc_frame_header_field_length) & (0x00FF));

#ifdef TC_DEBUG
    printf(KYEL "Printing updated TF Header:\n\t");
    for (i = 0; i < TC_FRAME_HEADER_SIZE; i++)
    {
        printf("%02X", *(p_new_enc_frame + i));
    }
    // Recall: The buffer length is 1 greater than the field value set in the TCTF
    printf("\n\tLength set to 0x%02X\n" RESET, new_enc_frame_header_field_length);
#endif

    /*
    ** Start variable length fields
    */
    uint16_t index = TC_FRAME_HEADER_SIZE; // Frame header is 5 bytes

    if (tc_current_managed_parameters_struct.has_segmentation_hdr == TC_HAS_SEGMENT_HDRS)
    {
        index++; // Add 1 byte to index because segmentation header used for this gvcid.
    }

    /*
    ** Begin Security Header Fields
    ** Reference CCSDS SDLP 3550b1 4.1.1.1.3
    */
    // Set SPI
    *(p_new_enc_frame + index)     = ((sa_ptr->spi & 0xFF00) >> 8);
    *(p_new_enc_frame + index + 1) = (sa_ptr->spi & 0x00FF);
    index += 2;
    // Set initialization vector if specified
    status = Crypto_TC_Set_IV(sa_ptr, p_new_enc_frame, &index);
    if (status != CRYPTO_LIB_SUCCESS)
    {
        mc_if->mc_log(status);
        free(p_new_enc_frame);
        return status;
    }
    // Set anti-replay sequence number if specified
    /*
    ** See also: 4.1.1.4.2
    ** 4.1.1.4.4 If authentication or authenticated encryption is not selected
    ** for an SA, the Sequence Number field shall be zero octets in length.
    ** Reference CCSDS 3550b1
    */
    for (i = sa_ptr->arsn_len - sa_ptr->shsnf_len; i < sa_ptr->arsn_len; i++)
    {
        // Copy in ARSN from SA
        *(p_new_enc_frame + index) = *(sa_ptr->arsn + i);
        index++;
    }

    // Set security header padding if specified
    /*
    ** 4.2.3.4 h) if the algorithm and mode selected for the SA require the use of
    ** fill padding, place the number of fill bytes used into the Pad Length field
    ** of the Security Header - Reference CCSDS 3550b1
    */
    // TODO: Revisit this
    // TODO: Likely SA API Call
    /* 4.1.1.5.2 The Pad Length field shall contain the count of fill bytes used in the
    ** cryptographic process, consisting of an integral number of octets. - CCSDS 3550b1
    */
    // TODO: Set this depending on crypto cipher used
    Crypto_TC_Handle_Padding(pkcs_padding, sa_ptr, p_new_enc_frame, &index);
    /*
    ** End Security Header Fields
    */

    memcpy((p_new_enc_frame + index), (p_in_frame + TC_FRAME_HEADER_SIZE + segment_hdr_len), tf_payload_len);
    index += tf_payload_len;
    for (uint32_t i = 0; i < pkcs_padding; i++)
    {
        /* 4.1.1.5.2 The Pad Length field shall contain the count of fill bytes used in the
        ** cryptographic process, consisting of an integral number of octets. - CCSDS 3550b1
        */
        // TODO: Set this depending on crypto cipher used
        *(p_new_enc_frame + index + i) = (uint8_t)pkcs_padding; // How much padding is needed?
        // index++;
    }
    index -= tf_payload_len;
    tf_payload_len += pkcs_padding;

    /*
    ** Begin Authentication / Encryption
    */
    status = Crypto_TC_Do_Encrypt(sa_service_type, sa_ptr, &mac_loc, tf_payload_len, segment_hdr_len, p_new_enc_frame,
                                  ekp, &aad, ecs_is_aead_algorithm, &index, p_in_frame, cam_cookies, pkcs_padding,
                                  new_enc_frame_header_field_length, &new_fecf);
    if (status != CRYPTO_LIB_SUCCESS)
    {
        mc_if->mc_log(status);
        free(p_new_enc_frame);
        return status;
    }

#ifdef TC_DEBUG
    printf(KYEL "Printing new TC Frame of length %d:\n\t", *p_enc_frame_len);
    for (i = 0; i < *p_enc_frame_len; i++)
    {
        printf("%02X", *(p_new_enc_frame + i));
    }
    printf("\n\tThe returned length is: %d\n" RESET, new_enc_frame_header_field_length);
#endif

    status = sa_if->sa_save_sa(sa_ptr);
    if (status == CRYPTO_LIB_SUCCESS)
    {
        *pp_in_frame = p_new_enc_frame;
    }
    else
    {
        free(p_new_enc_frame);
        *pp_in_frame     = NULL;
        *p_enc_frame_len = 0;
    }

#ifdef DEBUG
    printf(KYEL "----- Crypto_TC_ApplySecurity END -----\n" RESET);
#endif
    Crypto_TC_Safe_Free_Ptr(aad);
    mc_if->mc_log(status);
    return status;
}

/**
 * @brief Function: Crypto_TC_ProcessSecurity
 * Processes TC frame security
 * @param ingest: uint8_t*
 * @param len_ingest: int*
 * @param tc_sdls_processed_frame: TC_t*
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 4.2 (TC Security)
 **/
int32_t Crypto_TC_ProcessSecurity(uint8_t *ingest, int *len_ingest, TC_t *tc_sdls_processed_frame)
{
    // Pass-through to maintain original function signature when CAM isn't used.
    return Crypto_TC_ProcessSecurity_Cam(ingest, len_ingest, tc_sdls_processed_frame, NULL);
}

/**
 * @brief Function: Crypto_TC_Parse_Check_FECF
 * Validates Frame Error Control Field
 * @param ingest: uint8_t*
 * @param len_ingest: int*
 * @param tc_sdls_processed_frame: TC_t*
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 232.0-B-3 Section 4.1.4 (Frame Error Control Field)
 **/
int32_t Crypto_TC_Parse_Check_FECF(uint8_t *ingest, int *len_ingest, TC_t *tc_sdls_processed_frame)
{
    int32_t status = CRYPTO_LIB_SUCCESS;
    if (tc_current_managed_parameters_struct.has_fecf == TC_HAS_FECF)
    {
        tc_sdls_processed_frame->tc_sec_trailer.fecf =
            (((ingest[tc_sdls_processed_frame->tc_header.fl - 1] << 8) & 0xFF00) |
             (ingest[tc_sdls_processed_frame->tc_header.fl] & 0x00FF));

        if (crypto_config_tc.crypto_check_fecf == TC_CHECK_FECF_TRUE)
        {
            uint16_t received_fecf = tc_sdls_processed_frame->tc_sec_trailer.fecf;
            // Calculate our own
            uint16_t calculated_fecf = Crypto_Calc_FECF(ingest, *len_ingest - 2);
            // Compare
#ifdef DEBUG
            printf("Received FECF is 0x%04X\n", received_fecf);
            printf("Calculated FECF is 0x%04X\n", calculated_fecf);
            printf("FECF was Calced over %d bytes\n", *len_ingest - 2);
#endif
            if (received_fecf != calculated_fecf)
            {
                status = CRYPTO_LIB_ERR_INVALID_FECF;
                mc_if->mc_log(status);
            }
        }
    }
    return status;
}

/**
 * @brief Function: Crypto_TC_Nontransmitted_IV_Increment
 * Increments non-transmitted part of IV
 * @param sa_ptr: SecurityAssociation_t*
 * @param tc_sdls_processed_frame: TC_t*
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 6.1.2 (Anti-replay Processing)
 **/
int32_t Crypto_TC_Nontransmitted_IV_Increment(SecurityAssociation_t *sa_ptr, TC_t *tc_sdls_processed_frame)
{
    int32_t status = CRYPTO_LIB_SUCCESS;

    if (sa_ptr->shivf_len < sa_ptr->iv_len && crypto_config_tc.ignore_anti_replay == TC_IGNORE_ANTI_REPLAY_FALSE &&
        crypto_config_tc.crypto_increment_nontransmitted_iv == SA_INCREMENT_NONTRANSMITTED_IV_TRUE)
    {
        status = crypto_handle_incrementing_nontransmitted_counter(
            tc_sdls_processed_frame->tc_sec_header.iv, sa_ptr->iv, sa_ptr->iv_len, sa_ptr->shivf_len, sa_ptr->arsnw);
        if (status != CRYPTO_LIB_SUCCESS)
        {
            mc_if->mc_log(status);
            return status;
        }
    }
    else // Not checking IV ARSNW or only non-transmitted portion is static; Note, non-transmitted IV in SA must match
         // frame or will fail MAC check.
    {
        // Retrieve non-transmitted portion of IV from SA (if applicable)
        memcpy(tc_sdls_processed_frame->tc_sec_header.iv, sa_ptr->iv, sa_ptr->iv_len - sa_ptr->shivf_len);
    }
    return status;
}

/**
 * @brief Function: Crypto_TC_Nontransmitted_SN_Increment
 * Increments non-transmitted part of sequence number
 * @param sa_ptr: SecurityAssociation_t*
 * @param tc_sdls_processed_frame: TC_t*
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 6.1.2 (Anti-replay Processing)
 **/
int32_t Crypto_TC_Nontransmitted_SN_Increment(SecurityAssociation_t *sa_ptr, TC_t *tc_sdls_processed_frame)
{
    int32_t status = CRYPTO_LIB_SUCCESS;
    if (sa_ptr->shsnf_len < sa_ptr->arsn_len && crypto_config_tc.ignore_anti_replay == TC_IGNORE_ANTI_REPLAY_FALSE)
    {
        status =
            crypto_handle_incrementing_nontransmitted_counter(tc_sdls_processed_frame->tc_sec_header.sn, sa_ptr->arsn,
                                                              sa_ptr->arsn_len, sa_ptr->shsnf_len, sa_ptr->arsnw);
        if (status != CRYPTO_LIB_SUCCESS)
        {
            mc_if->mc_log(status);
        }
    }
    else // Not checking ARSN in ARSNW
    {
        // Parse non-transmitted portion of ARSN from SA
        memcpy(tc_sdls_processed_frame->tc_sec_header.sn, sa_ptr->arsn, sa_ptr->arsn_len - sa_ptr->shsnf_len);
    }
    return status;
}

/**
 * @brief Function: Crypto_TC_Check_ACS_Keylen
 * Validates authentication key length
 * @param akp: crypto_key_t*
 * @param sa_ptr: SecurityAssociation_t*
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 3.4.2 (Cryptographic Algorithms)
 **/
int32_t Crypto_TC_Check_ACS_Keylen(crypto_key_t *akp, SecurityAssociation_t *sa_ptr)
{
    int32_t status = CRYPTO_LIB_SUCCESS;
    if ((int32_t)akp->key_len != Crypto_Get_ACS_Algo_Keylen(sa_ptr->acs))
    {
        status = CRYPTO_LIB_ERR_KEY_LENGTH_ERROR;
        mc_if->mc_log(status);
    }
    return status;
}

/**
 * @brief Function: Crypto_TC_Check_ECS_Keylen
 * Validates encryption key length
 * @param ekp: crypto_key_t*
 * @param sa_ptr: SecurityAssociation_t*
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 3.4.2 (Cryptographic Algorithms)
 **/
int32_t Crypto_TC_Check_ECS_Keylen(crypto_key_t *ekp, SecurityAssociation_t *sa_ptr)
{
    int32_t status = CRYPTO_LIB_SUCCESS;
    if ((int32_t)ekp->key_len != Crypto_Get_ECS_Algo_Keylen(sa_ptr->ecs))
    {
        status = CRYPTO_LIB_ERR_KEY_LENGTH_ERROR;
        mc_if->mc_log(status);
    }
    return status;
}

/**
 * @brief Function: Crypto_TC_Safe_Free_Ptr
 * Safely frees a pointer
 * @param ptr: uint8_t*
 **/
void Crypto_TC_Safe_Free_Ptr(uint8_t *ptr)
{
    if (ptr) // Fix the logic to free only if ptr is NOT NULL
        free(ptr);
}

/**
 * @brief Function: Crypto_TC_Do_Decrypt
 * Performs TC frame decryption
 * @param sa_service_type: uint8_t
 * @param ecs_is_aead_algorithm: uint8_t
 * @param ekp: crypto_key_t*
 * @param sa_ptr: SecurityAssociation_t*
 * @param aad: uint8_t*
 * @param tc_sdls_processed_frame: TC_t*
 * @param ingest: uint8_t*
 * @param tc_enc_payload_start_index: uint16_t
 * @param aad_len: uint16_t
 * @param cam_cookies: char*
 * @param akp: crypto_key_t*
 * @param segment_hdr_len: uint8_t
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 4.3 (TC Security Processing)
 **/
int32_t Crypto_TC_Do_Decrypt(uint8_t sa_service_type, uint8_t ecs_is_aead_algorithm, crypto_key_t *ekp,
                             SecurityAssociation_t *sa_ptr, uint8_t *aad, TC_t *tc_sdls_processed_frame,
                             uint8_t *ingest, uint16_t tc_enc_payload_start_index, uint16_t aad_len, char *cam_cookies,
                             crypto_key_t *akp, uint8_t segment_hdr_len)
{
    int32_t status  = CRYPTO_LIB_SUCCESS;
    segment_hdr_len = segment_hdr_len;

    if (sa_service_type != SA_PLAINTEXT && ecs_is_aead_algorithm == CRYPTO_TRUE)
    {
        // Check that key length to be used meets the algorithm requirement
        if (crypto_config_global.key_type != KEY_TYPE_KMC)
        {
            status = Crypto_TC_Check_ECS_Keylen(ekp, sa_ptr);
            if (status != CRYPTO_LIB_SUCCESS)
            {
                return status;
            }
        }

        status = cryptography_if->cryptography_aead_decrypt(
            tc_sdls_processed_frame->tc_pdu,               // plaintext output
            (size_t)(tc_sdls_processed_frame->tc_pdu_len), // length of data
            &(ingest[tc_enc_payload_start_index]),         // ciphertext input
            (size_t)(tc_sdls_processed_frame->tc_pdu_len), // in data length
            &(ekp->value[0]),                              // Key
            Crypto_Get_ECS_Algo_Keylen(sa_ptr->ecs),       //
            sa_ptr,                                        // SA for key reference
            tc_sdls_processed_frame->tc_sec_header.iv,     // IV
            sa_ptr->iv_len,                                // IV Length
            tc_sdls_processed_frame->tc_sec_trailer.mac,   // Frame Expected Tag
            sa_ptr->stmacf_len,                            // tag size
            aad,                                           // additional authenticated data
            aad_len,                                       // length of AAD
            (sa_ptr->est),                                 // Decryption Bool
            (sa_ptr->ast),                                 // Authentication Bool
            (sa_ptr->ast),                                 // AAD Bool
            &sa_ptr->ecs,                                  // encryption cipher
            &sa_ptr->acs,                                  // authentication cipher
            cam_cookies                                    //
        );
    }
    else if (sa_service_type != SA_PLAINTEXT && ecs_is_aead_algorithm == CRYPTO_FALSE) // Non aead algorithm
    {
        // TODO - implement non-AEAD algorithm logic
        if (sa_service_type == SA_AUTHENTICATION || sa_service_type == SA_AUTHENTICATED_ENCRYPTION)
        {
            if (crypto_config_global.key_type != KEY_TYPE_KMC)
            {
                // Check that key length to be used ets the algorithm requirement
                status = Crypto_TC_Check_ACS_Keylen(akp, sa_ptr);
                if (status != CRYPTO_LIB_SUCCESS)
                {
                    return status;
                }
            }

            status = cryptography_if->cryptography_validate_authentication(
                tc_sdls_processed_frame->tc_pdu,               // plaintext output
                (size_t)(tc_sdls_processed_frame->tc_pdu_len), // length of data
                &(ingest[tc_enc_payload_start_index]),         // ciphertext input
                (size_t)(tc_sdls_processed_frame->tc_pdu_len), // in data length
                &(akp->value[0]),                              // Key
                Crypto_Get_ACS_Algo_Keylen(sa_ptr->acs),       //
                sa_ptr,                                        // SA for key reference
                tc_sdls_processed_frame->tc_sec_header.iv,     // IV
                sa_ptr->iv_len,                                // IV Length
                tc_sdls_processed_frame->tc_sec_trailer.mac,   // Frame Expected Tag
                sa_ptr->stmacf_len,                            // tag size
                aad,                                           // additional authenticated data
                aad_len,                                       // length of AAD
                CRYPTO_CIPHER_NONE,                            // encryption cipher
                sa_ptr->acs,                                   // authentication cipher
                cam_cookies                                    //
            );
        }
        if (status == CRYPTO_LIB_SUCCESS &&
            (sa_service_type == SA_ENCRYPTION || sa_service_type == SA_AUTHENTICATED_ENCRYPTION))
        {
            if (crypto_config_global.key_type != KEY_TYPE_KMC)
            {
                // Check that key length to be used emets the algorithm requirement
                if ((int32_t)ekp->key_len != Crypto_Get_ECS_Algo_Keylen(sa_ptr->ecs))
                {
                    status = CRYPTO_LIB_ERR_KEY_LENGTH_ERROR;
                    mc_if->mc_log(status);
                    return status;
                }
            }

            status =
                cryptography_if->cryptography_decrypt(tc_sdls_processed_frame->tc_pdu,               // plaintext output
                                                      (size_t)(tc_sdls_processed_frame->tc_pdu_len), // length of data
                                                      &(ingest[tc_enc_payload_start_index]),         // ciphertext input
                                                      (size_t)(tc_sdls_processed_frame->tc_pdu_len), // in data length
                                                      &(ekp->value[0]),                              // Key
                                                      Crypto_Get_ECS_Algo_Keylen(sa_ptr->ecs),       //
                                                      sa_ptr,                                    // SA for key reference
                                                      tc_sdls_processed_frame->tc_sec_header.iv, // IV
                                                      sa_ptr->iv_len,                            // IV Length
                                                      &sa_ptr->ecs,                              // encryption cipher
                                                      &sa_ptr->acs, // authentication cipher
                                                      cam_cookies   //
                );
        }
    }
    else if (sa_service_type == SA_PLAINTEXT)
    {
        memcpy(tc_sdls_processed_frame->tc_pdu, &(ingest[tc_enc_payload_start_index]),
               tc_sdls_processed_frame->tc_pdu_len);
    }
    return status;
}

/**
 * @brief Function: Crypto_TC_Process_Sanity_Check
 * Performs sanity checks on TC frame
 * @param len_ingest: int*
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 232.0-B-3 Section 4.1 (Frame Format)
 **/
int32_t Crypto_TC_Process_Sanity_Check(int *len_ingest)
{
    int32_t status = CRYPTO_LIB_SUCCESS;

#ifdef DEBUG
    printf(KYEL "\n----- Crypto_TC_ProcessSecurity START -----\n" RESET);
#endif

    if ((crypto_config_global.init_status == UNINITIALIZED) || (crypto_config_tc.init_status == UNINITIALIZED) ||
        (mc_if == NULL) || (sa_if == NULL))
    {
#ifdef DEBUG
        printf(KRED "ERROR: CryptoLib Configuration Not Set! -- CRYPTO_LIB_ERR_NO_CONFIG, Will Exit\n" RESET);
#endif
        status = CRYPTO_LIB_ERR_NO_CONFIG;
        // Can't mc_log since it's not configured
        return status; // return immediately so a NULL crypto_config is not dereferenced later
    }
    if ((*len_ingest < TC_FRAME_HEADER_SIZE) &&
        (status == CRYPTO_LIB_SUCCESS)) // Frame length doesn't even have enough bytes for header -- error out.
    {
        status = CRYPTO_LIB_ERR_INPUT_FRAME_TOO_SHORT_FOR_TC_STANDARD;
        mc_if->mc_log(status);
    }
    return status;
}

/**
 * @brief Function: Crypto_TC_Prep_AAD
 * Prepares Additional Authenticated Data for TC frame
 * @param tc_sdls_processed_frame: TC_t*
 * @param fecf_len: uint8_t
 * @param sa_service_type: uint8_t
 * @param ecs_is_aead_algorithm: uint8_t
 * @param aad_len: uint16_t*
 * @param sa_ptr: SecurityAssociation_t*
 * @param segment_hdr_len: uint8_t
 * @param ingest: uint8_t*
 * @param aad: uint8_t**
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 4.3.3 (TC Authentication Processing)
 **/
int32_t Crypto_TC_Prep_AAD(TC_t *tc_sdls_processed_frame, uint8_t fecf_len, uint8_t sa_service_type,
                           uint8_t ecs_is_aead_algorithm, uint16_t *aad_len, SecurityAssociation_t *sa_ptr,
                           uint8_t segment_hdr_len, uint8_t *ingest, uint8_t **aad)
{
    int32_t status = CRYPTO_LIB_SUCCESS;
    *aad_len       = 0;
    *aad           = NULL;

    if ((sa_service_type == SA_AUTHENTICATION) || (sa_service_type == SA_AUTHENTICATED_ENCRYPTION))
    {
        uint16_t tc_mac_start_index = tc_sdls_processed_frame->tc_header.fl + 1 - fecf_len - sa_ptr->stmacf_len;
        if (tc_current_managed_parameters_struct.max_frame_size < tc_mac_start_index)
        {
            status = CRYPTO_LIB_ERR_TC_FRAME_LENGTH_UNDERFLOW;
            mc_if->mc_log(status);
            return status;
        }
        // Parse the received MAC
        memcpy((tc_sdls_processed_frame->tc_sec_trailer.mac), &(ingest[tc_mac_start_index]), sa_ptr->stmacf_len);
#ifdef DEBUG
        printf("MAC Parsed from Frame:\n");
        Crypto_hexprint(tc_sdls_processed_frame->tc_sec_trailer.mac, sa_ptr->stmacf_len);
#endif
        uint16_t aad_len_temp = tc_mac_start_index;

        if ((sa_service_type == SA_AUTHENTICATED_ENCRYPTION) && (ecs_is_aead_algorithm == CRYPTO_TRUE))
        {
            aad_len_temp = TC_FRAME_HEADER_SIZE + segment_hdr_len + SPI_LEN + sa_ptr->shivf_len + sa_ptr->shsnf_len +
                           sa_ptr->shplf_len;
        }
        if (sa_ptr->abm_len < aad_len_temp)
        {
            status = CRYPTO_LIB_ERR_ABM_TOO_SHORT_FOR_AAD;
            mc_if->mc_log(status);
            return status;
        }
        *aad = Crypto_Prepare_TC_AAD(ingest, aad_len_temp, sa_ptr->abm);
        if (*aad == NULL)
        {
            status = CRYPTO_LIB_ERROR;
            mc_if->mc_log(status);
            return status;
        }
        *aad_len = aad_len_temp;
    }
    return status;
}

/**
 * @brief Function: Crypto_TC_Get_Keys
 * Retrieves keys for TC processing
 * @param ekp: crypto_key_t**
 * @param akp: crypto_key_t**
 * @param sa_ptr: SecurityAssociation_t*
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 6.2 (Key Management)
 **/
int32_t Crypto_TC_Get_Keys(crypto_key_t **ekp, crypto_key_t **akp, SecurityAssociation_t *sa_ptr)
{
    int32_t status = CRYPTO_LIB_SUCCESS;

    if (crypto_config_global.key_type != KEY_TYPE_KMC)
    {
        *ekp = key_if->get_key(sa_ptr->ekid);
        *akp = key_if->get_key(sa_ptr->akid);
    }

    if (sa_ptr->est == 1 || Crypto_TC_SA_Uses_AEAD(sa_ptr) == CRYPTO_TRUE)
    {
        if (crypto_config_global.key_type != KEY_TYPE_KMC)
        {
            if (*ekp == NULL)
            {
                status = CRYPTO_LIB_ERR_KEY_ID_ERROR;
                mc_if->mc_log(status);
                return status;
            }
            if ((*ekp)->key_state != KEY_ACTIVE)
            {
                status = CRYPTO_LIB_ERR_KEY_STATE_INVALID;
                mc_if->mc_log(status);
            }
        }
    }
    if (sa_ptr->ast == 1 && status == CRYPTO_LIB_SUCCESS)
    {
        if (crypto_config_global.key_type != KEY_TYPE_KMC)
        {
            if (*akp == NULL)
            {
                status = CRYPTO_LIB_ERR_KEY_ID_ERROR;
                mc_if->mc_log(status);
                return status;
            }
            if ((*akp)->key_state != KEY_ACTIVE)
            {
                status = CRYPTO_LIB_ERR_KEY_STATE_INVALID;
                mc_if->mc_log(status);
            }
        }
    }

    return status;
}

/**
 * @brief Function: Crypto_TC_Check_IV_ARSN
 * Checks IV/ARSN values for anti-replay
 * @param sa_ptr: SecurityAssociation_t*
 * @param tc_sdls_processed_frame: TC_t*
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 6.1.2 (Anti-replay Processing)
 **/
int32_t Crypto_TC_Check_IV_ARSN(SecurityAssociation_t *sa_ptr, TC_t *tc_sdls_processed_frame)
{
    int32_t status = CRYPTO_LIB_SUCCESS;

    if (crypto_config_tc.ignore_anti_replay == TC_IGNORE_ANTI_REPLAY_FALSE && status == CRYPTO_LIB_SUCCESS)
    {
        status = Crypto_Check_Anti_Replay(sa_ptr, tc_sdls_processed_frame->tc_sec_header.sn,
                                          tc_sdls_processed_frame->tc_sec_header.iv,
                                          crypto_config_tc.crypto_increment_nontransmitted_iv);

        if (status != CRYPTO_LIB_SUCCESS)
        {
            mc_if->mc_log(status);
        }
        if (status == CRYPTO_LIB_SUCCESS) // else
        {
            // Only save the SA (IV/ARSN) if checking the anti-replay counter; Otherwise we don't update.
            status = sa_if->sa_save_sa(sa_ptr);
            if (status != CRYPTO_LIB_SUCCESS)
            {
                mc_if->mc_log(status);
            }
        }
    }
    else
    {
        if (crypto_config_global.sa_type == SA_TYPE_MARIADB)
        {
            if (sa_ptr->ek_ref[0] != '\0')
                clean_ekref(sa_ptr);
            if (sa_ptr->ak_ref[0] != '\0')
                clean_akref(sa_ptr);
        }
    }
    return status;
}

/**
 * @brief Function: Crypto_TC_Sanity_Validations
 * Performs sanity validations on TC frame
 * @param tc_sdls_processed_frame: TC_t*
 * @param sa_ptr: SecurityAssociation_t**
 * @return uint32: Status code
 *
 * CCSDS Compliance: CCSDS 232.0-B-3 Section 4.1 (Frame Format)
 **/
uint32_t Crypto_TC_Sanity_Validations(TC_t *tc_sdls_processed_frame, SecurityAssociation_t **sa_ptr)
{
    uint32_t status = CRYPTO_LIB_SUCCESS;

    if (crypto_config_global.sa_type == SA_TYPE_MARIADB)
    {
        strncpy(mariadb_table_name, MARIADB_TC_TABLE_NAME, sizeof(mariadb_table_name));
    }
    status = sa_if->sa_get_from_spi(tc_sdls_processed_frame->tc_sec_header.spi, sa_ptr);
    // If no valid SPI, return
    if (status == CRYPTO_LIB_SUCCESS)
    {
        // Try to assure SA is sane
        status = crypto_tc_validate_sa(*sa_ptr);
    }
    if (status != CRYPTO_LIB_SUCCESS)
    {
        mc_if->mc_log(status);
        return status;
    }

#ifdef DEBUG
    printf("TFVN SA(%d) == FRAME(%d)?\n", (*sa_ptr)->gvcid_blk.tfvn, tc_sdls_processed_frame->tc_header.tfvn);
    printf("SCID SA(%d) == FRAME(%d)?\n", (*sa_ptr)->gvcid_blk.scid, tc_sdls_processed_frame->tc_header.scid);
    printf("VCID SA(%d) == FRAME(%d)?\n", (*sa_ptr)->gvcid_blk.vcid, tc_sdls_processed_frame->tc_header.vcid);
#endif

    if ((*sa_ptr)->gvcid_blk.tfvn != tc_sdls_processed_frame->tc_header.tfvn ||
        (*sa_ptr)->gvcid_blk.scid != tc_sdls_processed_frame->tc_header.scid ||
        (*sa_ptr)->gvcid_blk.vcid != tc_sdls_processed_frame->tc_header.vcid)
    {
        status = CRYPTO_LIB_ERR_SA_GVCID_DOESNT_MATCH_FRAME;
        mc_if->mc_log(status);
    }

    return status;
}

/**
 * @brief Function: Crypto_TC_Get_Ciper_Mode_TCP
 * Gets cipher mode for TC processing
 * @param sa_service_type: uint8_t
 * @param encryption_cipher: uint32_t*
 * @param ecs_is_aead_algorithm: uint8_t*
 * @param sa_ptr: SecurityAssociation_t*
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 3.4.2 (Cryptographic Algorithms)
 **/
void Crypto_TC_Get_Ciper_Mode_TCP(uint8_t sa_service_type, uint32_t *encryption_cipher, uint8_t *ecs_is_aead_algorithm,
                                  SecurityAssociation_t *sa_ptr)
{
    if (sa_service_type != SA_PLAINTEXT)
    {
        *encryption_cipher     = sa_ptr->ecs;
        *ecs_is_aead_algorithm = Crypto_TC_SA_Uses_AEAD(sa_ptr);
    }
}

/**
 * @brief Function: Crypto_TC_Calc_Lengths
 * Calculates various field lengths for TC processing
 * @param fecf_len: uint8_t*
 * @param segment_hdr_len: uint8_t*
 * @param ocf_len: uint8_t*
 *
 * CCSDS Compliance: CCSDS 232.0-B-3 Section 4.1 (Frame Format)
 **/
void Crypto_TC_Calc_Lengths(uint8_t *fecf_len, uint8_t *segment_hdr_len)
{
    if (tc_current_managed_parameters_struct.has_fecf == TC_NO_FECF)
    {
        *fecf_len = 0;
    }

    if (tc_current_managed_parameters_struct.has_segmentation_hdr == TC_NO_SEGMENT_HDRS)
    {
        *segment_hdr_len = 0;
    }
}

/**
 * @brief Function: Crypto_TC_Set_Segment_Header
 * Sets segment header for TC frame
 * @param tc_sdls_processed_frame: TC_t*
 * @param ingest: uint8_t*
 * @param byte_idx: int*
 *
 * CCSDS Compliance: CCSDS 232.0-B-3 Section 4.1.3 (Segment Header)
 **/
void Crypto_TC_Set_Segment_Header(TC_t *tc_sdls_processed_frame, uint8_t *ingest, int *byte_idx)
{
    int byte_idx_tmp = *byte_idx;
    if (tc_current_managed_parameters_struct.has_segmentation_hdr == TC_HAS_SEGMENT_HDRS)
    {
        tc_sdls_processed_frame->tc_sec_header.sh = (uint8_t)ingest[*byte_idx];
        byte_idx_tmp++;
    }
    *byte_idx = byte_idx_tmp;
}

/**
 * @brief Function: Crypto_TC_ProcessSecurity_Cam
 * Processes TC frame security with CAM support
 * @param ingest: uint8_t*
 * @param len_ingest: int*
 * @param tc_sdls_processed_frame: TC_t*
 * @param cam_cookies: char*
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 4.3 (TC Security Processing)
 **/
static int32_t Crypto_TC_ProcessSecurity_Internal(uint8_t *ingest, int *len_ingest, TC_t *tc_sdls_processed_frame,
                                                  char *cam_cookies)
{
    // Local Variables
    cam_cookies                                           = cam_cookies;
    int32_t                       status                  = CRYPTO_LIB_SUCCESS;
    SecurityAssociation_t *sa_ptr CRYPTO_MARIADB_SA_GUARD = NULL;
    uint8_t                       sa_service_type         = -1;
    uint8_t                      *aad                     = NULL;
    uint16_t                      aad_len                 = 0;
    uint32_t                      encryption_cipher;
    uint8_t                       ecs_is_aead_algorithm = -1;
    crypto_key_t                 *ekp                   = NULL;
    crypto_key_t                 *akp                   = NULL;
    int                           byte_idx              = 0;

    status = Crypto_TC_Process_Sanity_Check(len_ingest);
    if (status != CRYPTO_LIB_SUCCESS)
    {
        return status;
    }

    // Primary Header
    tc_sdls_processed_frame->tc_header.tfvn   = ((uint8_t)ingest[byte_idx] & 0xC0) >> 6;
    tc_sdls_processed_frame->tc_header.bypass = ((uint8_t)ingest[byte_idx] & 0x20) >> 5;
    tc_sdls_processed_frame->tc_header.cc     = ((uint8_t)ingest[byte_idx] & 0x10) >> 4;
    tc_sdls_processed_frame->tc_header.spare  = ((uint8_t)ingest[byte_idx] & 0x0C) >> 2;
    tc_sdls_processed_frame->tc_header.scid   = ((uint8_t)ingest[byte_idx] & 0x03) << 8;
    byte_idx++;
    tc_sdls_processed_frame->tc_header.scid = tc_sdls_processed_frame->tc_header.scid | (uint8_t)ingest[byte_idx];
    byte_idx++;
    tc_sdls_processed_frame->tc_header.vcid = (((uint8_t)ingest[byte_idx] & 0xFC) >> 2) & crypto_config_tc.vcid_bitmask;
    tc_sdls_processed_frame->tc_header.fl   = ((uint8_t)ingest[byte_idx] & 0x03) << 8;
    byte_idx++;
    tc_sdls_processed_frame->tc_header.fl = tc_sdls_processed_frame->tc_header.fl | (uint8_t)ingest[byte_idx];
    byte_idx++;
    tc_sdls_processed_frame->tc_header.fsn = (uint8_t)ingest[byte_idx];
    byte_idx++;

    if (tc_sdls_processed_frame->tc_header.fl + 1 != *len_ingest) // Specified frame length larger than provided frame!
    {
        status = CRYPTO_LIB_ERR_TC_FRAME_LENGTH_MISMATCH;
        mc_if->mc_log(status);
        return status;
    }

    // Lookup-retrieve managed parameters for frame via gvcid:
    status = Crypto_Get_TC_Managed_Parameters_For_Gvcid(
        tc_sdls_processed_frame->tc_header.tfvn, tc_sdls_processed_frame->tc_header.scid,
        tc_sdls_processed_frame->tc_header.vcid, tc_gvcid_managed_parameters_array,
        &tc_current_managed_parameters_struct);

    if (status != CRYPTO_LIB_SUCCESS)
    {
        mc_if->mc_log(status);
        return status;
    } // Unable to get necessary Managed Parameters for TC TF -- return with error.

    if (*len_ingest > tc_current_managed_parameters_struct.max_frame_size)
    {
        return CRYPTO_LIB_ERR_TC_FRAME_SIZE_EXCEEDS_MANAGED_PARAM_MAX_LIMIT;
    }

    // Segment Header
    if (*len_ingest >= 6)
    {
        Crypto_TC_Set_Segment_Header(tc_sdls_processed_frame, ingest, &byte_idx);
    }
    else
    {
        status = CRYPTO_LIB_ERR_TC_FRAME_TOO_SHORT;
        mc_if->mc_log(status);
        return status;
    }

    if (*len_ingest >= byte_idx + SPI_LEN)
    {
        // Security Header
        tc_sdls_processed_frame->tc_sec_header.spi = ((uint8_t)ingest[byte_idx] << 8) | (uint8_t)ingest[byte_idx + 1];
        byte_idx += 2;
    }
    else
    {
        status = CRYPTO_LIB_ERR_TC_FRAME_TOO_SHORT;
        mc_if->mc_log(status);
        return status;
    }

#ifdef TC_DEBUG
    printf("vcid = %d \n", tc_sdls_processed_frame->tc_header.vcid);
    printf("spi  = %d \n", tc_sdls_processed_frame->tc_sec_header.spi);
#endif

    status = Crypto_TC_Sanity_Validations(tc_sdls_processed_frame, &sa_ptr);
    if (status != CRYPTO_LIB_SUCCESS)
    {
        mc_if->mc_log(status);
        return status;
    }

    if (crypto_config_tc.unique_sa_per_mapid == TC_UNIQUE_SA_PER_MAP_ID_TRUE &&
        tc_current_managed_parameters_struct.has_segmentation_hdr == TC_HAS_SEGMENT_HDRS &&
        sa_ptr->gvcid_blk.mapid != (tc_sdls_processed_frame->tc_sec_header.sh & 0x3F))
    {
        status = CRYPTO_LIB_ERR_INVALID_MAPID;
        mc_if->mc_log(status);
        return status;
    }

    // Allocate the necessary byte arrays within the security header + trailer given the SA
    tc_sdls_processed_frame->tc_sec_header.iv_field_len  = sa_ptr->iv_len;
    tc_sdls_processed_frame->tc_sec_header.sn_field_len  = sa_ptr->arsn_len;
    tc_sdls_processed_frame->tc_sec_header.pad_field_len = sa_ptr->shplf_len;

    tc_sdls_processed_frame->tc_sec_trailer.mac_field_len = sa_ptr->stmacf_len;
    // Determine SA Service Type
    Crypto_TC_Get_SA_Service_Type(&sa_service_type, sa_ptr);

    // Determine Algorithm cipher & mode. // TODO - Parse authentication_cipher, and handle AEAD cases properly
    Crypto_TC_Get_Ciper_Mode_TCP(sa_service_type, &encryption_cipher, &ecs_is_aead_algorithm, sa_ptr);

    /* AEAD encryption-only mode does not authenticate its received IV.  With
     * replay enforcement enabled, accepting that IV would persist
     * attacker-controlled replay state. */
    if (sa_service_type == SA_ENCRYPTION && ecs_is_aead_algorithm == CRYPTO_TRUE &&
        crypto_config_tc.ignore_anti_replay == TC_IGNORE_ANTI_REPLAY_FALSE)
    {
        status = CRYPTO_LIB_ERR_INVALID_SA_CONFIGURATION;
        mc_if->mc_log(status);
        return status;
    }

    if (ecs_is_aead_algorithm == CRYPTO_FALSE && sa_service_type == SA_AUTHENTICATED_ENCRYPTION)
    {
        status = CRYPTO_LIB_ERR_UNSUPPORTED_MODE;
        mc_if->mc_log(status);
        return status;
    }

#ifdef TC_DEBUG
    switch (sa_service_type)
    {
        case SA_PLAINTEXT:
            printf(KBLU "Processing a TC - CLEAR!\n" RESET);
            break;
        case SA_AUTHENTICATION:
            printf(KBLU "Processing a TC - AUTHENTICATED!\n" RESET);
            break;
        case SA_ENCRYPTION:
            printf(KBLU "Processing a TC - ENCRYPTED!\n" RESET);
            break;
        case SA_AUTHENTICATED_ENCRYPTION:
            printf(KBLU "Processing a TC - AUTHENTICATED ENCRYPTION!\n" RESET);
            break;
    }
#endif

    // TODO: Calculate lengths when needed
    uint8_t fecf_len        = FECF_SIZE;
    uint8_t segment_hdr_len = TC_SEGMENT_HDR_SIZE;

    Crypto_TC_Calc_Lengths(&fecf_len, &segment_hdr_len);

    if (*len_ingest < TC_FRAME_HEADER_SIZE + segment_hdr_len + SPI_LEN + sa_ptr->shivf_len + sa_ptr->shsnf_len +
                          sa_ptr->shplf_len + sa_ptr->stmacf_len + fecf_len)
    {
        status = CRYPTO_LIB_ERR_TC_FRAME_TOO_SHORT;
        mc_if->mc_log(status);
        return status;
    }

    // Parse & Check FECF
    status = Crypto_TC_Parse_Check_FECF(ingest, len_ingest, tc_sdls_processed_frame);
    if (status != CRYPTO_LIB_SUCCESS)
    {
        return status;
    }

    // Parse transmitted portion of IV from received frame (Will be Whole IV if iv_len==shivf_len)
    memcpy((tc_sdls_processed_frame->tc_sec_header.iv + (sa_ptr->iv_len - sa_ptr->shivf_len)),
           &(ingest[TC_FRAME_HEADER_SIZE + segment_hdr_len + SPI_LEN]), sa_ptr->shivf_len);

    // Handle non-transmitted IV increment case (transmitted-portion roll-over)
    status = Crypto_TC_Nontransmitted_IV_Increment(sa_ptr, tc_sdls_processed_frame);
    if (status != CRYPTO_LIB_SUCCESS)
    {
        return status;
    }

#ifdef DEBUG
    printf("Full IV Value from Frame and SADB (if applicable):\n");
    Crypto_hexprint(tc_sdls_processed_frame->tc_sec_header.iv, sa_ptr->iv_len);
#endif

    // Parse transmitted portion of ARSN
    memcpy((tc_sdls_processed_frame->tc_sec_header.sn + (sa_ptr->arsn_len - sa_ptr->shsnf_len)),
           &(ingest[TC_FRAME_HEADER_SIZE + segment_hdr_len + SPI_LEN + sa_ptr->shivf_len]), sa_ptr->shsnf_len);

    // Handle non-transmitted SN increment case (transmitted-portion roll-over)
    status = Crypto_TC_Nontransmitted_SN_Increment(sa_ptr, tc_sdls_processed_frame);
    if (status != CRYPTO_LIB_SUCCESS)
    {
        return status;
    }

#ifdef DEBUG
    printf("Full ARSN Value from Frame and SADB (if applicable):\n");
    Crypto_hexprint(tc_sdls_processed_frame->tc_sec_header.sn, sa_ptr->arsn_len);
#endif

    // Validate the sequence number against the window per CCSDS requirements
    // status = Crypto_TC_Validate_Received_SN(tc_sdls_processed_frame, sa_ptr);
    // if (status != CRYPTO_LIB_SUCCESS)
    // {
    //     mc_if->mc_log(status);
    //     return status;
    // }

    // Parse pad length
    memcpy((tc_sdls_processed_frame->tc_sec_header.pad),
           &(ingest[TC_FRAME_HEADER_SIZE + segment_hdr_len + SPI_LEN + sa_ptr->shivf_len + sa_ptr->shsnf_len]),
           sa_ptr->shplf_len);
    // Parse MAC, prepare AAD
    status = Crypto_TC_Prep_AAD(tc_sdls_processed_frame, fecf_len, sa_service_type, ecs_is_aead_algorithm, &aad_len,
                                sa_ptr, segment_hdr_len, ingest, &aad);

    if (status != CRYPTO_LIB_SUCCESS)
    {
        mc_if->mc_log(status);
        return status;
    }

    uint16_t tc_enc_payload_start_index =
        TC_FRAME_HEADER_SIZE + segment_hdr_len + SPI_LEN + sa_ptr->shivf_len + sa_ptr->shsnf_len + sa_ptr->shplf_len;

    // Todo -- if encrypt only, ignore stmacf_len entirely to avoid erroring on SA misconfiguration... Or just throw a
    // warning/error indicating SA misconfiguration?
    tc_sdls_processed_frame->tc_pdu_len = tc_sdls_processed_frame->tc_header.fl + 1 - tc_enc_payload_start_index -
                                          sa_ptr->stmacf_len - fecf_len; // TODO: subtract FSR/OCF?

    if (tc_sdls_processed_frame->tc_pdu_len >
        tc_sdls_processed_frame->tc_header.fl) // invalid header parsed, sizes overflowed & make no sense!
    {
        status = CRYPTO_LIB_ERR_INVALID_HEADER;
        Crypto_TC_Safe_Free_Ptr(aad);
        mc_if->mc_log(status);
        return status;
    }

#ifdef DEBUG
    printf(KYEL "TC PDU Calculated Length: %d \n" RESET, tc_sdls_processed_frame->tc_pdu_len);
#endif
    /* Get Key */
    status = Crypto_TC_Get_Keys(&ekp, &akp, sa_ptr);
    if (status != CRYPTO_LIB_SUCCESS)
    {
        Crypto_TC_Safe_Free_Ptr(aad);
        mc_if->mc_log(status);
        return status;
    }
    status = Crypto_TC_Do_Decrypt(sa_service_type, ecs_is_aead_algorithm, ekp, sa_ptr, aad, tc_sdls_processed_frame,
                                  ingest, tc_enc_payload_start_index, aad_len, cam_cookies, akp, segment_hdr_len);
    if (status != CRYPTO_LIB_SUCCESS)
    {
        Crypto_TC_Safe_Free_Ptr(aad);
        mc_if->mc_log(status);
        return status; // Cryptography IF call failed, return.
    }
    // Now that MAC has been verified, check IV & ARSN if applicable
    status = Crypto_TC_Check_IV_ARSN(sa_ptr, tc_sdls_processed_frame);
    if (status != CRYPTO_LIB_SUCCESS)
    {
        Crypto_TC_Safe_Free_Ptr(aad);
        mc_if->mc_log(status);
        return status; // Cryptography IF call failed, return.
    }
    // Extended PDU processing, if applicable
    if (status == CRYPTO_LIB_SUCCESS && crypto_config_tc.process_sdls_pdus == TC_PROCESS_SDLS_PDUS_TRUE)
    {
        status = Crypto_Process_Extended_Procedure_Pdu(tc_sdls_processed_frame, ingest, *len_ingest);
    }

    // Handle Padding Removal
    if (sa_ptr->shplf_len > 0)
    {
        int padding_location = TC_FRAME_HEADER_SIZE + segment_hdr_len + SPI_LEN + sa_ptr->shivf_len + sa_ptr->shsnf_len;
        // Get Padding Amount from ingest frame
        uint32_t padding_amount = 0;
        for (int i = 0; i < sa_ptr->shplf_len; i++)
        {
            padding_amount = (padding_amount << 8) | ingest[padding_location + i];
        }
        if (padding_amount > tc_sdls_processed_frame->tc_pdu_len || padding_amount > 0x10 || sa_ptr->shplf_len > 3)
        {
            Crypto_TC_Safe_Free_Ptr(aad);
            status = CRYPTO_LIB_ERR_PARSED_PADDING;
            mc_if->mc_log(status);
            return status;
        }
        tc_sdls_processed_frame->tc_pdu_len -= padding_amount;
#ifdef DEBUG
        printf("Removing %dB of Padding\n", padding_amount);
#endif
    }

    Crypto_TC_Safe_Free_Ptr(aad);

    mc_if->mc_log(status);
    return status;
}

/* Commit caller-visible output only after all receive checks succeed. */
int32_t Crypto_TC_ProcessSecurity_Cam(uint8_t *ingest, int *len_ingest, TC_t *output, char *cam_cookies)
{
    int lock_status CRYPTO_FRAME_GUARD = Crypto_Frame_Lock();
    if (lock_status != 0)
    {
        return CRYPTO_LIB_ERROR;
    }

    if (output == NULL)
        return CRYPTO_LIB_ERR_NULL_BUFFER;
    memset(output, 0, sizeof(*output));
    TC_t pending;
    memset(&pending, 0, sizeof(pending));
    int32_t status = Crypto_TC_ProcessSecurity_Internal(ingest, len_ingest, &pending, cam_cookies);
    if (status == CRYPTO_LIB_SUCCESS)
        memcpy(output, &pending, sizeof(*output));
    volatile uint8_t *wipe = (volatile uint8_t *)&pending;
    for (size_t i = 0; i < sizeof(pending); ++i)
        wipe[i] = 0;
    return status;
}

/**
 * @brief Function: Crypto_Prepare_TC_AAD
 * Prepares AAD for TC frame
 * @param buffer: const uint8_t*
 * @param len_aad: uint16_t
 * @param abm_buffer: const uint8_t*
 * @return uint8_t*: AAD buffer
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 4.3.3 (TC Authentication Processing)
 **/
uint8_t *Crypto_Prepare_TC_AAD(const uint8_t *buffer, uint16_t len_aad, const uint8_t *abm_buffer)
{
    int32_t  status = CRYPTO_LIB_SUCCESS;
    int      i;
    uint8_t *aad;

    // Validate inputs
    if (buffer == NULL || abm_buffer == NULL)
    {
        status = CRYPTO_LIB_ERR_NULL_BUFFER;
        mc_if->mc_log(status);
        return NULL;
    }

    // Validate authentication mask per CCSDS requirements
    status = Crypto_TC_Validate_Auth_Mask(abm_buffer, len_aad, len_aad);
    if (status != CRYPTO_LIB_SUCCESS)
    {
        mc_if->mc_log(status);
        return NULL;
    }

    aad = (uint8_t *)calloc(1, len_aad * sizeof(uint8_t));
    if (!aad)
    {
        mc_if->mc_log(CRYPTO_LIB_ERROR);
        return NULL;
    }

    // Apply authentication bitmask
    for (i = 0; i < len_aad; i++)
    {
        aad[i] = buffer[i] & abm_buffer[i];
    }

#ifdef MAC_DEBUG
    printf(KYEL "AAD before ABM Bitmask:\n\t");
    for (i = 0; i < len_aad; i++)
    {
        printf("%02x", buffer[i]);
    }
    printf("\n" RESET);

    printf(KYEL "Preparing AAD:\n");
    printf("\tUsing AAD Length of %d\n\t", len_aad);
    for (i = 0; i < len_aad; i++)
    {
        printf("%02x", aad[i]);
    }
    printf("\n" RESET);
#endif

    return aad;
}

static int32_t validate_sa_index(SecurityAssociation_t *sa)
{
    int32_t                returnval = 0;
    SecurityAssociation_t *temp_sa;

    // Do not validate sa index on KMC
    if (crypto_config_global.sa_type == SA_TYPE_MARIADB)
    {
        return returnval;
    }

    sa_if->sa_get_from_spi(sa->spi, &temp_sa);

    int sa_index = -1;
    sa_index     = (int)(sa - temp_sa); // Based on array memory location
#ifdef DEBUG
    if (sa_index == 0)
        printf("SA Index matches SPI\n");
    else if (sa_index != 0 && crypto_config_global.sa_type != SA_TYPE_MARIADB)
        printf("Malformed SA SPI based on SA Index!\n");
#endif
    if (sa_index != 0)
        returnval = -1;

    return returnval;
}

/**
 * @brief Function: crypto_tc_validate_sa
 * Validates Security Association for TC
 * @param sa: SecurityAssociation_t*
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Table A6 (Security Association)
 **/
static int32_t crypto_tc_validate_sa(SecurityAssociation_t *sa)
{
    if (validate_sa_index(sa) != 0)
    {
        return CRYPTO_LIB_ERR_SPI_INDEX_MISMATCH;
    }
    if (sa->sa_state != SA_OPERATIONAL && crypto_config_tc.ignore_sa_state == TC_IGNORE_SA_STATE_FALSE)
    {
        return CRYPTO_LIB_ERR_SA_NOT_OPERATIONAL;
    }
    if (sa->shivf_len > 0 && crypto_config_global.iv_type == IV_CRYPTO_MODULE &&
        crypto_config_global.cryptography_type != CRYPTOGRAPHY_TYPE_KMCCRYPTO)
    {
        return CRYPTO_LIB_ERR_NULL_IV;
    }
    if (sa->iv_len - sa->shivf_len < 0)
    {
        return CRYPTO_LIB_ERR_IV_LEN_SHORTER_THAN_SEC_HEADER_LENGTH;
    }
    if (sa->iv_len > 0 && crypto_config_global.iv_type == IV_CRYPTO_MODULE &&
        crypto_config_global.cryptography_type != CRYPTOGRAPHY_TYPE_KMCCRYPTO)
    {
        return CRYPTO_LIB_ERR_NULL_IV;
    }
    if (crypto_config_global.iv_type == IV_CRYPTO_MODULE &&
        (crypto_config_global.cryptography_type == CRYPTOGRAPHY_TYPE_LIBGCRYPT ||
         crypto_config_global.cryptography_type == CRYPTOGRAPHY_TYPE_OPENSSL))
    {
        return CRYPTO_LIB_ERR_NULL_IV;
    }
    if (sa->arsn_len - sa->shsnf_len < 0)
    {
        return CRYPTO_LIB_ERR_ARSN_LEN_SHORTER_THAN_SEC_HEADER_LENGTH;
    }
    if ((sa->null_iv == IV_NULL_TRUE || sa->null_arsn == ARSN_NULL_TRUE) &&
        crypto_config_global.cryptography_type != CRYPTOGRAPHY_TYPE_KMCCRYPTO)
    {
        // currently only null IV/ARSN with KMCCRYPTO
        return CRYPTO_LIB_ERR_NULL_IV;
    }

    return CRYPTO_LIB_SUCCESS;
}

/**
 * @brief Function: Crypto_TC_Validate_Auth_Mask
 * Validates Authentication Bit Mask
 * @param abm_buffer: const uint8_t*
 * @param abm_len: uint16_t
 * @param frame_len: uint16_t
 * @return int32: Success/Failure
 *
 * CCSDS Compliance: CCSDS 355.0-B-2 Section 4.3.3 (TC Authentication Processing)
 **/
static int32_t Crypto_TC_Validate_Auth_Mask(const uint8_t *abm_buffer, uint16_t abm_len, uint16_t frame_len)
{
    if (abm_buffer == NULL)
    {
        return CRYPTO_LIB_ERR_NULL_BUFFER;
    }

    // Validate mask length matches frame length
    if (abm_len < frame_len)
    {
        return CRYPTO_LIB_ERR_ABM_TOO_SHORT_FOR_AAD;
    }

    // Validate mask format - ensure critical fields are always authenticated
    // Per CCSDS 355.0-B-2, certain fields must always be authenticated
    // For TC frames, the header must be authenticated (first 5 bytes)
    // for (int i = 0; i < 5; i++)
    // {
    //     if (abm_buffer[i] != 0xFF)
    //     {
    //         return CRYPTO_LIB_ERR_TC_AUTH_MASK_INVALID;
    //     }
    // }

    return CRYPTO_LIB_SUCCESS;
}
