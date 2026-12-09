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
#ifndef CRYPTO_ERROR_H
#define CRYPTO_ERROR_H

/*
 *  *** IMPORTANT READ ***
 *  If error codes are added to this header file, their enum string must be added to the error lists (in crypto_error.c)
 *  AND the appropriate _ERROR_CODE_MAX must be updated below!
 */

#define CRYPTO_CONFIGURATION_NOT_COMPLETE               100
#define CRYPTO_MANAGED_PARAM_CONFIGURATION_NOT_COMPLETE 101
#define CRYPTO_MARIADB_CONFIGURATION_NOT_COMPLETE       102
#define MANAGED_PARAMETERS_FOR_GVCID_NOT_FOUND          103

#define SADB_INVALID_SADB_TYPE 200
#define SADB_NULL_SA_USED      201

#define SADB_MARIADB_CONNECTION_FAILED 300
#define SADB_QUERY_FAILED              301
#define SADB_QUERY_EMPTY_RESULTS       302
#define SADB_INSERT_FAILED             303
#define SADB_INVALID_SA_FIELD_VALUE    304

#define CRYPTOGRAPHY_INVALID_CRYPTO_INTERFACE_TYPE      400
#define CRYPTOGRAPHY_UNSUPPORTED_OPERATION_FOR_KEY_RING 401
#define CRYPTOGRAPHY_LIBRARY_INITIALIZIATION_ERROR      402

#define CRYPTOGRAPHY_KMC_CRYPTO_SERVICE_CONFIGURATION_NOT_COMPLETE 500
#define CRYPTOGRAPHY_KMC_CURL_INITIALIZATION_FAILURE               501
#define CRYPTOGRAPHY_KMC_CRYPTO_SERVICE_CONNECTION_ERROR           502
#define CRYPTOGRAPHY_KMC_CRYPTO_SERVICE_AEAD_ENCRYPT_ERROR         503
#define CRYPTOGRAPHY_KMC_CRYPTO_SERVICE_AEAD_DECRYPT_ERROR         504
#define CRYPTOGRAPHY_KMC_CRYPTO_JSON_PARSE_ERROR                   505
#define CRYPTOGRAPHY_KMC_CIPHER_TEXT_NOT_FOUND_IN_JSON_RESPONSE    506
#define CRYPTOGRAPHY_KMC_CRYPTO_SERVICE_GENERIC_FAILURE            507
#define CRYPTOGRAPHY_KMC_CRYPTO_SERVICE_AUTHENTICATION_ERROR       508
#define CRYPTOGRAPHY_KMC_CRYPTO_SERVICE_MAC_VALIDATION_ERROR       509
#define CRYPTOGRAPHY_KMC_ICV_NOT_FOUND_IN_JSON_RESPONSE            510
#define CRYPTOGRAPHY_KMC_NULL_ENCRYPTION_KEY_REFERENCE_IN_SA       511
#define CRYPTOGRAPHY_KMC_NULL_AUTHENTICATION_KEY_REFERENCE_IN_SA   512
#define CRYPTOGRAPHY_KMC_CRYPTO_SERVICE_EMPTY_RESPONSE             513
#define CRYPTOGRAPHY_KMC_CRYPTO_SERVICE_DECRYPT_ERROR              514
#define CRYPTOGRAPHY_KMC_CRYPTO_SERVICE_ENCRYPT_ERROR              515
#define CRYPTOGRAPHY_KMC_BASE64_DECRYPT_ERROR                      516
#define CRYPTOGRAPHY_KMC_BASE64URL_DECRYPT_ERROR                   517
#define CRYPTOGRAPHY_KMC_AUTH_TAG_MISMATCH                         518
#define CRYPTOGRAPHY_KMC_BAD_PADDING                               519
#define CRYPTOGRAPHY_KMC_ILLEGAL_BLOCK_SIZE                        520
#define CRYPTOGRAPHY_KMC_INVALID_KEY                               521
#define CRYPTOGRAPHY_KMC_INVALID_ALGORITHM_PARAMETER               522
#define CRYPTOGRAPHY_KMC_UNSUPPORTED_ALGORITHM                     523
#define CRYPTOGRAPHY_KMC_NO_KEY_SOURCE                             524
#define CRYPTOGRAPHY_KMC_KEY_ERROR                                 525
#define CRYPTOGRAPHY_KMC_KMS_UNREACHABLE                           526
#define CRYPTOGRAPHY_KMC_METADATA_INVALID                          527
#define CRYPTOGRAPHY_KMC_INVALID_INPUT                             528
#define CRYPTOGRAPHY_KMC_INVALID_PARAMETER                         529
#define CRYPTOGRAPHY_KMC_CONFIG_ERROR                              530
#define CRYPTOGRAPHY_KMC_ALGORITHM_ERROR                           531
#define CRYPTOGRAPHY_KMC_UNKNOWN                                   532

#define CAM_CONFIG_NOT_SUPPORTED_ERROR                      600
#define CAM_INVALID_COOKIE_FILE_CONFIGURATION_NULL          601
#define CAM_AUTHENTICATION_FAILURE_REDIRECT                 602
#define CAM_AUTHENTICATION_REQUIRED                         603
#define CAM_GET_SSO_TOKEN_FAILURE                           604
#define CAM_INVALID_CONFIGURATION_ACCESS_MANAGER_URI_NULL   605
#define CAM_INVALID_CONFIGURATION_KEYTAB_FILE_PATH_NULL     606
#define CAM_INVALID_CONFIGURATION_KEYTAB_FILE_USERNAME_NULL 607
#define CAM_KEYTAB_FILE_KINIT_FAILURE                       608
#define CAM_KERBEROS_REQUEST_TIME_OUT                       609
#define CAM_MAX_AUTH_RETRIES_REACHED                        610

#define CRYPTO_LIB_SUCCESS                                                  (0)
#define CRYPTO_LIB_ERROR                                                    (-1)
#define CRYPTO_LIB_ERR_NO_INIT                                              (-2)
#define CRYPTO_LIB_ERR_INVALID_TFVN                                         (-3)
#define CRYPTO_LIB_ERR_INVALID_SCID                                         (-4)
#define CRYPTO_LIB_ERR_INVALID_VCID                                         (-5)
#define CRYPTO_LIB_ERR_INVALID_MAPID                                        (-6)
#define CRYPTO_LIB_ERR_INVALID_CC_FLAG                                      (-7)
#define CRYPTO_LIB_ERR_NO_OPERATIONAL_SA                                    (-8)
#define CRYPTO_LIB_ERR_NULL_BUFFER                                          (-9)
#define CRYPTO_LIB_ERR_UT_BYTE_MISMATCH                                     (-10)
#define CRYPTO_LIB_ERR_NO_CONFIG                                            (-11)
#define CRYPTO_LIB_ERR_INVALID_FECF                                         (-12)
#define CRYPTO_LIB_ERR_ARSN_OUTSIDE_WINDOW                                  (-13)
#define CRYPTO_LIB_ERR_LIBGCRYPT_ERROR                                      (-14)
#define CRYPTO_LIB_ERR_AUTHENTICATION_ERROR                                 (-15)
#define CRYPTO_LIB_ERR_NULL_IV                                              (-16)
#define CRYPTO_LIB_ERR_NULL_ABM                                             (-17)
#define CRYPTO_LIB_ERR_DECRYPT_ERROR                                        (-18)
#define CRYPTO_LIB_ERR_ABM_TOO_SHORT_FOR_AAD                                (-19)
#define CRYPTO_LIB_ERR_MAC_RETRIEVAL_ERROR                                  (-20)
#define CRYPTO_LIB_ERR_MAC_VALIDATION_ERROR                                 (-21)
#define CRYPTO_LIB_ERR_INVALID_HEADER                                       (-22)
#define CRYPTO_LIB_ERR_IV_OUTSIDE_WINDOW                                    (-23)
#define CRYPTO_LIB_ERR_NULL_ARSN                                            (-24)
#define CRYPTO_LIB_ERR_NULL_SA                                              (-25)
#define CRYPTO_LIB_ERR_UNSUPPORTED_ACS                                      (-26)
#define CRYPTO_LIB_ERR_ENCRYPTION_ERROR                                     (-27)
#define CRYPTO_LIB_ERR_INVALID_SA_CONFIGURATION                             (-28)
#define CRYPTO_LIB_ERR_TC_FRAME_SIZE_EXCEEDS_MANAGED_PARAM_MAX_LIMIT        (-29)
#define CRYPTO_LIB_ERR_TC_FRAME_SIZE_EXCEEDS_SPEC_LIMIT                     (-30)
#define CRYPTO_LIB_ERR_UNSUPPORTED_ECS                                      (-31)
#define CRYPTO_LIB_ERR_KEY_LENGTH_ERROR                                     (-32)
#define CRYPTO_LIB_ERR_NULL_ECS_PTR                                         (-33)
#define CRYPTO_LIB_ERR_IV_NOT_SUPPORTED_FOR_ACS_ALGO                        (-34)
#define CRYPTO_LIB_ERR_NULL_CIPHERS                                         (-35)
#define CRYPTO_LIB_ERR_NO_ECS_SET_FOR_ENCRYPTION_MODE                       (-36)
#define CRYPTO_LIB_ERR_IV_LEN_SHORTER_THAN_SEC_HEADER_LENGTH                (-37)
#define CRYPTO_LIB_ERR_ARSN_LEN_SHORTER_THAN_SEC_HEADER_LENGTH              (-38)
#define CRYPTO_LIB_ERR_FRAME_COUNTER_DOESNT_MATCH_SA                        (-39)
#define CRYPTO_LIB_ERR_INPUT_FRAME_TOO_SHORT_FOR_TC_STANDARD                (-40)
#define CRYPTO_LIB_ERR_INPUT_FRAME_LENGTH_SHORTER_THAN_FRAME_HEADERS_LENGTH (-41)
#define CRYPTO_LIB_ERR_UNSUPPORTED_ECS_MODE                                 (-42)
#define CRYPTO_LIB_ERR_NULL_MODE_PTR                                        (-43)
#define CRYPTO_LIB_ERR_UNSUPPORTED_MODE                                     (-44)
#define CRYPTO_LIB_ERR_INPUT_FRAME_TOO_SHORT_FOR_TM_STANDARD                (-45)
#define CRYPTO_LIB_ERR_TC_ENUM_USED_FOR_TM_CONFIG                           (-46)
#define CRYPTO_LIB_ERR_KEY_ID_ERROR                                         (-47)
#define CRYPTO_LIB_ERR_MC_INIT                                              (-48)
#define CRYPTO_LIB_ERR_INPUT_FRAME_TOO_SHORT_FOR_AOS_STANDARD               (-49)
#define CRYPTO_LIB_ERR_TC_ENUM_USED_FOR_AOS_CONFIG                          (-50)
#define CRYPTO_LIB_ERR_INVALID_SA_SERVICE_TYPE                              (-51)
#define CRYPTO_LIB_ERR_FAIL_SA_SAVE                                         (-52)
#define CRYPTO_LIB_ERR_FAIL_SA_LOAD                                         (-53)
#define CRYPTO_LIB_ERR_EXCEEDS_MANAGED_PARAMETER_MAX_LIMIT                  (-54)
#define CRYPTO_LIB_ERR_KEY_VALIDATION                                       (-55)
#define CRYPTO_LIB_ERR_SPI_INDEX_OOB                                        (-56)
#define CRYPTO_LIB_ERR_SA_NOT_OPERATIONAL                                   (-57)
#define CRYPTO_LIB_ERR_IV_GREATER_THAN_MAX_LENGTH                           (-58)
#define CRYPTO_LIB_ERR_KEY_STATE_TRANSITION_ERROR                           (-59)
#define CRYPTO_LIB_ERR_SPI_INDEX_MISMATCH                                   (-60)
#define CRYPTO_LIB_ERR_KEY_STATE_INVALID                                    (-61)
#define CRYPTO_LIB_ERR_SDLS_EP_WRONG_SPI                                    (-62)
#define CRYPTO_LIB_ERR_SDLS_EP_NOT_BUILT                                    (-63)
#define CRYPTO_LIB_ERR_BAD_TLV_LENGTH                                       (-64)
#define CRYPTO_LIB_ERR_OTAR_BAD_TLV_LENGTH                                  (-65)
#define CRYPTO_LIB_ERR_SHIVF_LEN_GREATER_THAN_MAX_IV_SIZE                   (-66)
#define CRYPTO_LIB_ERR_SHSNF_LEN_GREATER_THAN_MAX_ARSN_SIZE                 (-67)
#define CRYPTO_LIB_ERR_ABM_LEN_GREATER_THAN_MAX_ABM_SIZE                    (-68)
#define CRYPTO_LIB_ERR_STMACF_LEN_GREATER_THAN_MAX_MAC_SIZE                 (-69)
#define CRYPTO_LIB_ERR_SHPLF_LEN_GREATER_THAN_MAX_PAD_SIZE                  (-70)
#define CRYPTO_LIB_ERR_INVALID_SVC_TYPE_WITH_ARSN                           (-71)
#define CRYPTO_LIB_ERR_ARSN_LT_SHSNF                                        (-72)
#define CRYPTO_LIB_ERR_TC_FRAME_LENGTH_UNDERFLOW                            (-73)
#define CRYPTO_LIB_ERR_IV_EXCEEDS_INCREMENT_SIZE                            (-74)
#define CRYPTO_LIB_ERR_AOS_FRAME_LENGTH_UNDERFLOW                           (-75)
#define CRYPTO_LIB_ERR_TM_FRAME_LENGTH_UNDERFLOW                            (-76)
#define CRYPTO_LIB_ERR_AOS_FL_LT_MAX_FRAME_SIZE                             (-77)
#define CRYPTO_LIB_ERR_TM_FL_LT_MAX_FRAME_SIZE                              (-78)
#define CRYPTO_LIB_ERR_INVALID_FHECF                                        (-79)
#define CRYPTO_LIB_ERR_TM_SECONDARY_HDR_SIZE                                (-80)
#define CRYPTO_LIB_ERR_TM_SECONDARY_HDR_VN                                  (-81)
#define CRYPTO_LIB_ERR_TC_FRAME_LENGTH_MISMATCH                             (-82)
#define CRYPTO_LIB_ERR_SHPLF_LEN_LESS_THAN_MIN_PAD_SIZE                     (-83)
#define CRYPTO_LIB_ERR_INVALID_AOS_IZ_LENGTH                                (-84)
#define CRYPTO_LIB_ERR_INVALID_AOS_FRAME_LENGTH                             (-85)
#define CRYPTO_LIB_ERR_TM_FRAME_SIZE_EXCEEDS_SPEC_LIMIT                     (-86)
#define CRYPTO_LIB_ERR_AOS_FRAME_SIZE_EXCEEDS_SPEC_LIMIT                    (-87)
#define CRYPTO_LIB_ERR_AOS_FL_GT_MAX_FRAME_SIZE                             (-88)
#define CRYPTO_LIB_ERR_TM_FL_GT_MAX_FRAME_SIZE                              (-89)
#define CRYPTO_LIB_ERR_TM_APPLY_PADDING                                     (-90)
#define CRYPTO_LIB_ERR_BUFFER_SIZE                                          (-91)
#define CRYPTO_LIB_ERR_AOS_APPLY_PADDING                                    (-92)
#define CRYPTO_LIB_ERR_INVALID_SA_IV_CONFIG                                 (-93)
#define CRYPTO_LIB_ERR_INVALID_SA_ARSN_CONFIG                               (-94)
#define CRYPTO_LIB_ERR_TM_MAN_PARAM_FL_TOO_SHORT                            (-95)
#define CRYPTO_LIB_ERR_AOS_MAN_PARAM_FL_TOO_SHORT                           (-96)
#define CRYPTO_LIB_ERR_TM_FRAME_TOO_SHORT                                   (-97)
#define CRYPTO_LIB_ERR_AOS_FRAME_TOO_SHORT                                  (-98)
#define CRYPTO_LIB_ERR_SA_GVCID_DOESNT_MATCH_FRAME                          (-99)
#define CRYPTO_LIB_ERR_PARSED_PADDING                                       (-100)
#define CRYPTO_LIB_ERR_TC_FRAME_TOO_SHORT                                   (-101)
#define CRYPTO_LIB_ERR_TC_AUTH_MASK_INVALID                                 (-102)

#define CRYPTO_LIB_ERR_KEY_FILE_CONFIG                                      (-103)
#define CRYPTO_LIB_ERR_KEY_FILE_IO                                          (-104)
#define CRYPTO_LIB_ERR_KEY_FILE_FORMAT                                      (-105)

#define CRYPTO_CORE_ERROR_CODES_MAX -105

// Define codes for returning MDB Strings, and determining error based on strings
#define CAM_ERROR_CODES     600
#define CAM_ERROR_CODES_MAX 610

#define KMC_ERROR_CODES     500
#define KMC_ERROR_CODES_MAX 532

#define CRYPTO_INTERFACE_ERROR_CODES     400
#define CRYPTO_INTERFACE_ERROR_CODES_MAX 402

#define SADB_ERROR_CODES     300
#define SADB_ERROR_CODES_MAX 304

#define SADB_INTERFACE_ERROR_CODES     200
#define SADB_INTERFACE_ERROR_CODES_MAX 201

#define CONFIGURATION_ERROR_CODES     100
#define CONFIGURATION_ERROR_CODES_MAX 103

extern char *crypto_enum_errlist_core[];
extern char *crypto_enum_errlist_config[];
extern char *crypto_enum_errlist_sa_if[];
extern char *crypto_enum_errlist_sa_mariadb[];
extern char *crypto_enum_errlist_crypto_if[];
extern char *crypto_enum_errlist_crypto_kmc[];
extern char *crypto_enum_errlist_crypto_cam[];

#endif // CRYPTO_ERROR_H
