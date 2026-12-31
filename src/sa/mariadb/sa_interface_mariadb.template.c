/*
 * Copyright 2021, by the California Institute of Technology.
 * ALL RIGHTS RESERVED. United States Government Sponsorship acknowledged.
 * Any commercial use must be negotiated with the Office of Technology
 * Transfer at the California Institute of Technology.
 *
 * This software may be subject to U.S. export control laws. By accepting
 * this software, the user agrees to comply with all applicable U.S.
 * export laws and regulations. User has the responsibility to obtain
 * export licenses, or other export authority as may be required before
 * exporting such information to foreign countries or providing access to
 * foreign persons.
 */

#include "crypto_config.h"
#include "crypto_error.h"
#include "crypto_print.h"
#include "crypto_structs.h"
#include "sa_interface.h"

#include <mysql/mysql.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Security Association Initialization Functions
static int32_t sa_config(void);
static int32_t sa_init(void);
static int32_t sa_close(void);
// Security Association Interaction Functions
static int32_t sa_get_from_spi(uint16_t, SecurityAssociation_t **);
static int32_t sa_get_operational_sa_from_gvcid(uint8_t, uint16_t, uint16_t, uint8_t, SecurityAssociation_t **);
static int32_t sa_save_sa(SecurityAssociation_t *sa);
// Security Association Utility Functions
static int32_t sa_stop(TC_t *tc_frame);
static int32_t sa_start(TC_t *tc_frame);
static int32_t sa_expire(TC_t *tc_frame);
static int32_t sa_rekey(TC_t *tc_frame);
static int32_t sa_status(uint8_t *);
static int32_t sa_create(TC_t *tc_frame);
static int32_t sa_setARSN(TC_t *tc_frame);
static int32_t sa_setARSNW(TC_t *tc_frame);
static int32_t sa_delete(TC_t *tc_frame);
// MySQL local functions
static int32_t finish_with_error_hard(MYSQL **con_loc, int err);
static int32_t finish_with_error_soft(MYSQL **con_loc, int err);
// MySQL Queries
static const char *SQL_SADB_GET_SA_BY_SPI =
    "SELECT "
    "spi,ekid,akid,sa_state,tfvn,scid,vcid,mapid,lpid,est,ast,shivf_len,shsnf_len,shplf_len,stmacf_len,ecs_len,HEX(ecs)"
    ",HEX(iv),iv_len,acs_len,HEX(acs),abm_len,HEX(abm),arsn_len,HEX(arsn),arsnw"
    " FROM %s WHERE spi='%d'";
static const char *SQL_SADB_GET_SA_BY_GVCID =
    "SELECT "
    "spi,ekid,akid,sa_state,tfvn,scid,vcid,mapid,lpid,est,ast,shivf_len,shsnf_len,shplf_len,stmacf_len,ecs_len,HEX(ecs)"
    ",HEX(iv),iv_len,acs_len,HEX(acs),abm_len,HEX(abm),arsn_len,HEX(arsn),arsnw"
    " FROM %s WHERE tfvn='%d' AND scid='%d' AND vcid='%d' AND mapid='%d' AND sa_state='%d'";
static const char *SQL_SADB_UPDATE_IV_ARC_BY_SPI =
    "UPDATE %s"
    " SET iv=X'%s', arsn=X'%s'"
    " WHERE spi='%d' AND tfvn='%d' AND scid='%d' AND vcid='%d' AND mapid='%d'";
// static const char *SQL_SADB_UPDATE_IV_ARC_BY_SPI_NULL_IV =
//     "UPDATE %s"
//     " SET arsn=X'%s'"
//     " WHERE spi='%d' AND tfvn='%d' AND scid='%d' AND vcid='%d' AND mapid='%d'";

// sa_if mariaDB private helper functions
static int32_t parse_sa_from_mysql_query(char *query, SecurityAssociation_t **security_association);
static int32_t convert_hexstring_to_byte_array(char *source_str, uint8_t *dest_buffer, uint16_t max_len);
static void    convert_byte_array_to_hexstring(void *src_buffer, size_t buffer_length, char *dest_str);

/*
** Global Variables
*/
// Security
static SaInterfaceStruct sa_if_struct;
static MYSQL            *con;

SaInterface get_sa_interface_mariadb(void)
{
    sa_if_struct.sa_config                        = sa_config;
    sa_if_struct.sa_init                          = sa_init;
    sa_if_struct.sa_close                         = sa_close;
    sa_if_struct.sa_get_from_spi                  = sa_get_from_spi;
    sa_if_struct.sa_get_operational_sa_from_gvcid = sa_get_operational_sa_from_gvcid;
    sa_if_struct.sa_stop                          = sa_stop;
    sa_if_struct.sa_save_sa                       = sa_save_sa;
    sa_if_struct.sa_start                         = sa_start;
    sa_if_struct.sa_expire                        = sa_expire;
    sa_if_struct.sa_rekey                         = sa_rekey;
    sa_if_struct.sa_status                        = sa_status;
    sa_if_struct.sa_create                        = sa_create;
    sa_if_struct.sa_setARSN                       = sa_setARSN;
    sa_if_struct.sa_setARSNW                      = sa_setARSNW;
    sa_if_struct.sa_delete                        = sa_delete;
    return &sa_if_struct;
}

static int32_t sa_config(void)
{
    return CRYPTO_LIB_SUCCESS;
}

static int32_t sa_init(void)
{
    int32_t status = CRYPTO_LIB_ERROR;
    if (sa_mariadb_config != NULL)
    {
        con = mysql_init(con);
        if (con != NULL)
        {
            // mysql_options is removed in MariaDB C connector v3, using mysql_optionsv
            //  Lots of small configuration differences between MySQL connector & MariaDB Connector
            //  Only MariaDB Connector is implemented here:
            //  https://wikidev.in/wiki/C/mysql_mysql_h/mysql_options | https://mariadb.com/kb/en/mysql_optionsv/
#if defined(MARIADB_BASE_VERSION)
            if (sa_mariadb_config->mysql_mtls_key != NULL)
            {
                mysql_optionsv(con, MYSQL_OPT_SSL_KEY, sa_mariadb_config->mysql_mtls_key);
            }
            if (sa_mariadb_config->mysql_mtls_cert != NULL)
            {
                mysql_optionsv(con, MYSQL_OPT_SSL_CERT, sa_mariadb_config->mysql_mtls_cert);
            }
            if (sa_mariadb_config->mysql_mtls_ca != NULL)
            {
                mysql_optionsv(con, MYSQL_OPT_SSL_CA, sa_mariadb_config->mysql_mtls_ca);
            }
            if (sa_mariadb_config->mysql_mtls_capath != NULL)
            {
                mysql_optionsv(con, MYSQL_OPT_SSL_CAPATH, sa_mariadb_config->mysql_mtls_capath);
            }
            if (sa_mariadb_config->mysql_tls_verify_server != CRYPTO_FALSE)
            {
                mysql_optionsv(con, MYSQL_OPT_SSL_VERIFY_SERVER_CERT, &(sa_mariadb_config->mysql_tls_verify_server));
            }
            if (sa_mariadb_config->mysql_mtls_client_key_password != NULL)
            {
                mysql_optionsv(con, MARIADB_OPT_TLS_PASSPHRASE, sa_mariadb_config->mysql_mtls_client_key_password);
            }
            if (sa_mariadb_config->mysql_require_secure_transport == CRYPTO_TRUE)
            {
                mysql_optionsv(con, MYSQL_OPT_SSL_ENFORCE, &(sa_mariadb_config->mysql_require_secure_transport));
            }
#else
            if (sa_mariadb_config->mysql_mtls_key != NULL)
            {
                mysql_options(con, MYSQL_OPT_SSL_KEY, sa_mariadb_config->mysql_mtls_key);
            }
            if (sa_mariadb_config->mysql_mtls_cert != NULL)
            {
                mysql_options(con, MYSQL_OPT_SSL_CERT, sa_mariadb_config->mysql_mtls_cert);
            }
            if (sa_mariadb_config->mysql_mtls_ca != NULL)
            {
                mysql_options(con, MYSQL_OPT_SSL_CA, sa_mariadb_config->mysql_mtls_ca);
            }
            if (sa_mariadb_config->mysql_mtls_capath != NULL)
            {
                mysql_options(con, MYSQL_OPT_SSL_CAPATH, sa_mariadb_config->mysql_mtls_capath);
            }
            /* Oracle MySQL Connector/C does not enable TLS just because the
             * certificate options above are present.  Require TLS explicitly
             * and verify the configured hostname against the server cert. */
            if (sa_mariadb_config->mysql_require_secure_transport == CRYPTO_TRUE)
            {
                unsigned int ssl_mode = sa_mariadb_config->mysql_tls_verify_server == CRYPTO_TRUE
                                            ? SSL_MODE_VERIFY_IDENTITY
                                            : SSL_MODE_REQUIRED;
                mysql_options(con, MYSQL_OPT_SSL_MODE, &ssl_mode);
            }
            else if (sa_mariadb_config->mysql_require_secure_transport == CRYPTO_FALSE)
            {
                if (sa_mariadb_config->mysql_tls_verify_server == CRYPTO_TRUE)
                {
                    unsigned int ssl_mode = SSL_MODE_VERIFY_IDENTITY;
                    mysql_options(con, MYSQL_OPT_SSL_MODE, &ssl_mode);
                }
            }

#endif

            // if encrypted connection (TLS) connection. No need for SSL Key
            if (mysql_real_connect(con, sa_mariadb_config->mysql_hostname, sa_mariadb_config->mysql_username,
                                   sa_mariadb_config->mysql_password, sa_mariadb_config->mysql_database,
                                   sa_mariadb_config->mysql_port, NULL, 0) == NULL)
            {
                // 0,NULL,0 are port number, unix socket, client flag
                status = finish_with_error_hard(&con, SADB_MARIADB_CONNECTION_FAILED);
            }
            else
            {
                status = CRYPTO_LIB_SUCCESS;
                if (status == CRYPTO_LIB_SUCCESS)
                {
#ifdef DEBUG
                    printf("sa_init created mysql connection successfully. \n");
#endif
                }
            }
        }
        else
        {
            // error
            fprintf(stderr,
                    "Error: sa_init() MySQL API function mysql_init() returned a connection object that is NULL\n");
        }
    }
    return status;
} // end int32_t sa_init()

static int32_t sa_close(void)
{
    if (con)
    {
        mysql_close(con);
        con = NULL;
    }

    return CRYPTO_LIB_SUCCESS;
}

// Security Association Interaction Functions
static int32_t sa_get_from_spi(uint16_t spi, SecurityAssociation_t **security_association)
{
    int32_t status = CRYPTO_LIB_SUCCESS;

    char spi_query[2048];
    snprintf(spi_query, sizeof(spi_query), SQL_SADB_GET_SA_BY_SPI, mariadb_table_name, spi);

    status = parse_sa_from_mysql_query(&spi_query[0], security_association);

    return status;
}
static int32_t sa_get_operational_sa_from_gvcid(uint8_t tfvn, uint16_t scid, uint16_t vcid, uint8_t mapid,
                                                SecurityAssociation_t **security_association)
{
    int32_t status = CRYPTO_LIB_SUCCESS;

    char gvcid_query[2048];
    snprintf(gvcid_query, sizeof(gvcid_query), SQL_SADB_GET_SA_BY_GVCID, mariadb_table_name, tfvn, scid, vcid, mapid,
             SA_OPERATIONAL);

    status = parse_sa_from_mysql_query(&gvcid_query[0], security_association);

    return status;
}
static int32_t sa_save_sa(SecurityAssociation_t *sa)
{
    int32_t status = CRYPTO_LIB_SUCCESS;
    if (sa == NULL)
    {
        return SADB_NULL_SA_USED;
    }

    char  update_sa_query[2048];
    char *iv_h = malloc(sa->iv_len * 2 + 1);

    if (sa->null_iv == IV_NULL_FALSE)
    {
        convert_byte_array_to_hexstring(sa->iv, sa->iv_len, iv_h);
    }
    else
    {
        iv_h[0] = '\0';
    }

    char *arsn_h = malloc(sa->arsn_len * 2 + 1);

    if (sa->null_arsn == ARSN_NULL_FALSE)
    {
        convert_byte_array_to_hexstring(sa->arsn, sa->arsn_len, arsn_h);
    }
    else
    {
        arsn_h[0] = '\0';
    }

    snprintf(update_sa_query, sizeof(update_sa_query), SQL_SADB_UPDATE_IV_ARC_BY_SPI, mariadb_table_name, iv_h, arsn_h,
             sa->spi, sa->gvcid_blk.tfvn, sa->gvcid_blk.scid, sa->gvcid_blk.vcid, sa->gvcid_blk.mapid);

    free(iv_h);
    free(arsn_h);
#ifdef SA_DEBUG
    fprintf(stderr, "MySQL Insert SA Query: %s \n", update_sa_query);
#endif

    // Crypto_saPrint(sa);
    if (mysql_query(con, update_sa_query))
    {
        status = finish_with_error_soft(&con, SADB_QUERY_FAILED);
    }
    // todo - if query fails, need to push failure message to error stack instead of just return code.

    return status;
}
// Security Association Utility Functions
static int32_t sa_stop(TC_t *tc_frame)
{
    tc_frame = tc_frame;
    return CRYPTO_LIB_SUCCESS;
}
static int32_t sa_start(TC_t *tc_frame)
{
    tc_frame = tc_frame;
    return CRYPTO_LIB_SUCCESS;
}
static int32_t sa_expire(TC_t *tc_frame)
{
    tc_frame = tc_frame;
    return CRYPTO_LIB_SUCCESS;
}
static int32_t sa_rekey(TC_t *tc_frame)
{
    tc_frame = tc_frame;
    return CRYPTO_LIB_SUCCESS;
}
static int32_t sa_status(uint8_t *ingest)
{
    ingest = ingest;
    return CRYPTO_LIB_SUCCESS;
}
static int32_t sa_create(TC_t *tc_frame)
{
    tc_frame = tc_frame;
    return CRYPTO_LIB_SUCCESS;
}
static int32_t sa_setARSN(TC_t *tc_frame)
{
    tc_frame = tc_frame;
    return CRYPTO_LIB_SUCCESS;
}
static int32_t sa_setARSNW(TC_t *tc_frame)
{
    tc_frame = tc_frame;
    return CRYPTO_LIB_SUCCESS;
}
static int32_t sa_delete(TC_t *tc_frame)
{
    tc_frame = tc_frame;
    return CRYPTO_LIB_SUCCESS;
}

// sa_if private helper functions
static int32_t parse_sa_from_mysql_query(char *query, SecurityAssociation_t **security_association)
{
    int32_t                status = CRYPTO_LIB_SUCCESS;
    SecurityAssociation_t *sa     = calloc(1, sizeof(SecurityAssociation_t));

#ifdef SA_DEBUG
    fprintf(stderr, "MySQL Query: %s \n", query);
#endif

    if (mysql_real_query(con, query, strlen(query)))
    { // query should be NUL terminated!
        status = finish_with_error_soft(&con, SADB_QUERY_FAILED);
        free(sa);
        return status;
    }
    // todo - if query fails, need to push failure message to error stack instead of just return code.

    MYSQL_RES *result = mysql_store_result(con);
    if (result == NULL)
    {
        status = finish_with_error_soft(&con, SADB_QUERY_EMPTY_RESULTS);
        free(sa);
        mysql_free_result(result);
        return status;
    }

    int num_rows = mysql_num_rows(result);
    if (num_rows == 0) // No rows returned in query!!
    {
        status = finish_with_error_soft(&con, SADB_QUERY_EMPTY_RESULTS);
        free(sa);
        mysql_free_result(result);
        return status;
    }

    int num_fields = mysql_num_fields(result);

    MYSQL_ROW    row;
    MYSQL_FIELD *field;

    char *field_names[num_fields]; //[64]; 64 == max length of column name in MySQL

    // TODO -- Need to store mysql query hex string and then malloc sa->iv according to size.
    // TODO -- IV && arsn && abm as uint8_t* instead of uint8[]!!!
    char *iv_byte_str  = NULL;
    char *arc_byte_str = NULL;
    char *abm_byte_str = NULL;
    char *ecs_byte_str = NULL;
    char *acs_byte_str = NULL;
    while ((row = mysql_fetch_row(result)))
    {
        unsigned long *row_lengths = mysql_fetch_lengths(result);
        if (row_lengths == NULL)
        {
            status = SADB_INVALID_SA_FIELD_VALUE;
            free(sa);
            mysql_free_result(result);
            return status;
        }
        for (int i = 0; i < num_fields; i++)
        {
            // Parse out all the field names.
            if (i == 0)
            {
                int field_idx = 0;
                while ((field = mysql_fetch_field(result)))
                {
                    field_names[field_idx] = field->name;
                    field_idx++;
                }
            }
            // Handle query results
            if (row[i] == NULL)
            {
                continue;
            } // Don't do anything with NULL fields from MySQL query.
            if (strcmp(field_names[i], "spi") == 0)
            {
                sa->spi = atoi(row[i]);
                continue;
            }
            if (strcmp(field_names[i], "ekid") == 0)
            {
                if (crypto_config_global.cryptography_type == CRYPTOGRAPHY_TYPE_LIBGCRYPT ||
                    crypto_config_global.cryptography_type == CRYPTOGRAPHY_TYPE_OPENSSL)
                {
                    sa->ekid = atoi(row[i]);
                }
                else // Cryptography Type KMC Crypto Service with PKCS12 String Key References
                {
                    sa->ekid = 0;
                    if (row_lengths[i] >= sizeof(sa->ek_ref))
                    {
                        status = SADB_INVALID_SA_FIELD_VALUE;
                        free(sa);
                        mysql_free_result(result);
                        return status;
                    }
                    memcpy(sa->ek_ref, row[i], row_lengths[i]);
                    sa->ek_ref[row_lengths[i]] = '\0';
                }
                continue;
            }
            if (strcmp(field_names[i], "akid") == 0)
            {
                if (crypto_config_global.cryptography_type == CRYPTOGRAPHY_TYPE_LIBGCRYPT ||
                    crypto_config_global.cryptography_type == CRYPTOGRAPHY_TYPE_OPENSSL)
                {
                    sa->akid = atoi(row[i]);
                }
                else // Cryptography Type KMC Crypto Service with PKCS12 String Key References
                {
                    if (row_lengths[i] >= sizeof(sa->ak_ref))
                    {
                        status = SADB_INVALID_SA_FIELD_VALUE;
                        free(sa);
                        mysql_free_result(result);
                        return status;
                    }
                    memcpy(sa->ak_ref, row[i], row_lengths[i]);
                    sa->ak_ref[row_lengths[i]] = '\0';
                }
                continue;
            }
            if (strcmp(field_names[i], "sa_state") == 0)
            {
                sa->sa_state = atoi(row[i]);
                continue;
            }
            if (strcmp(field_names[i], "tfvn") == 0)
            {
                sa->gvcid_blk.tfvn = atoi(row[i]);
                continue;
            }
            if (strcmp(field_names[i], "scid") == 0)
            {
                sa->gvcid_blk.scid = atoi(row[i]);
                continue;
            }
            if (strcmp(field_names[i], "vcid") == 0)
            {
                sa->gvcid_blk.vcid = atoi(row[i]);
                continue;
            }
            if (strcmp(field_names[i], "mapid") == 0)
            {
                sa->gvcid_blk.mapid = atoi(row[i]);
                continue;
            }
            if (strcmp(field_names[i], "lpid") == 0)
            {
                sa->lpid = atoi(row[i]);
                continue;
            }
            if (strcmp(field_names[i], "est") == 0)
            {
                sa->est = atoi(row[i]);
                continue;
            }
            if (strcmp(field_names[i], "ast") == 0)
            {
                sa->ast = atoi(row[i]);
                continue;
            }
            if (strcmp(field_names[i], "shivf_len") == 0)
            {
                sa->shivf_len = atoi(row[i]);
                if (sa->shivf_len > IV_SIZE)
                {
                    status = SADB_INVALID_SA_FIELD_VALUE;
                    mc_if->mc_log(status);
                    free(sa);
                    mysql_free_result(result);
                    return status;
                }
                continue;
            }
            if (strcmp(field_names[i], "iv_len") == 0)
            {
                sa->iv_len = atoi(row[i]);
                if (sa->iv_len > IV_SIZE)
                {
                    status = SADB_INVALID_SA_FIELD_VALUE;
                    mc_if->mc_log(status);
                    free(sa);
                    mysql_free_result(result);
                    return status;
                }
                continue;
            }
            if (strcmp(field_names[i], "shsnf_len") == 0)
            {
                sa->shsnf_len = atoi(row[i]);
                if (sa->shsnf_len > ARSN_SIZE)
                {
                    status = SADB_INVALID_SA_FIELD_VALUE;
                    mc_if->mc_log(status);
                    free(sa);
                    mysql_free_result(result);
                    return status;
                }
                continue;
            }
            if (strcmp(field_names[i], "shplf_len") == 0)
            {
                sa->shplf_len = atoi(row[i]);
                if (sa->shplf_len > PAD_SIZE)
                {
                    status = SADB_INVALID_SA_FIELD_VALUE;
                    mc_if->mc_log(status);
                    free(sa);
                    mysql_free_result(result);
                    return status;
                }
                continue;
            }
            if (strcmp(field_names[i], "stmacf_len") == 0)
            {
                sa->stmacf_len = atoi(row[i]);
                if (sa->stmacf_len > MAC_SIZE)
                {
                    status = SADB_INVALID_SA_FIELD_VALUE;
                    mc_if->mc_log(status);
                    free(sa);
                    mysql_free_result(result);
                    return status;
                }
                continue;
            }
            if (strcmp(field_names[i], "ecs_len") == 0)
            {
                sa->ecs_len = atoi(row[i]);
                if (sa->ecs_len > sizeof(sa->ecs))
                {
                    status = SADB_INVALID_SA_FIELD_VALUE;
                    free(sa);
                    mysql_free_result(result);
                    return status;
                }
                continue;
            }
            if (strcmp(field_names[i], "HEX(ecs)") == 0)
            {
                ecs_byte_str = row[i];
                continue;
            }
            if (strcmp(field_names[i], "HEX(iv)") == 0)
            {
                iv_byte_str = row[i];
                continue;
            }
            if (strcmp(field_names[i], "acs_len") == 0)
            {
                sa->acs_len = atoi(row[i]);
                if (sa->acs_len > sizeof(sa->acs))
                {
                    status = SADB_INVALID_SA_FIELD_VALUE;
                    free(sa);
                    mysql_free_result(result);
                    return status;
                }
                continue;
            }
            if (strcmp(field_names[i], "HEX(acs)") == 0)
            {
                acs_byte_str = row[i];
                continue;
            }
            if (strcmp(field_names[i], "abm_len") == 0)
            {
                sa->abm_len = atoi(row[i]);
                if (sa->abm_len > ABM_SIZE)
                {
                    status = SADB_INVALID_SA_FIELD_VALUE;
                    mc_if->mc_log(status);
                    free(sa);
                    mysql_free_result(result);
                    return status;
                }
                continue;
            }
            if (strcmp(field_names[i], "HEX(abm)") == 0)
            {
                abm_byte_str = row[i];
                continue;
            }
            if (strcmp(field_names[i], "arsn_len") == 0)
            {
                sa->arsn_len = atoi(row[i]);
                if (sa->arsn_len > ARSN_SIZE)
                {
                    status = SADB_INVALID_SA_FIELD_VALUE;
                    mc_if->mc_log(status);
                    free(sa);
                    mysql_free_result(result);
                    return status;
                }
                continue;
            }
            if (strcmp(field_names[i], "HEX(arsn)") == 0)
            {
                arc_byte_str = row[i];
                continue;
            }
            if (strcmp(field_names[i], "arsnw") == 0)
            {
                sa->arsnw = atoi(row[i]);
                continue;
            }
        }
    }

    if (iv_byte_str != NULL)
    {
        if (sa->iv_len > 0)
        {
            if (iv_byte_str[0] == '\0')
            {
                sa->null_iv = IV_NULL_TRUE;
            }
            status = convert_hexstring_to_byte_array(iv_byte_str, sa->iv, sa->iv_len);
        }
    }
    else
    {
        sa->null_iv = IV_NULL_TRUE;
    }

    if (status == CRYPTO_LIB_SUCCESS && arc_byte_str != NULL)
    {
        if (sa->arsn_len > 0)
        {
            if (arc_byte_str[0] == '\0')
            {
                sa->null_arsn = ARSN_NULL_TRUE;
            }
            status = convert_hexstring_to_byte_array(arc_byte_str, sa->arsn, sa->arsn_len);
        }
    }
    else
    {
        sa->null_arsn = ARSN_NULL_TRUE;
    }

    if (status == CRYPTO_LIB_SUCCESS && sa->abm_len > 0)
    {
        status = convert_hexstring_to_byte_array(abm_byte_str, sa->abm, sa->abm_len);
    }
    if (status == CRYPTO_LIB_SUCCESS && sa->ecs_len > 0)
    {
        if (ecs_byte_str == NULL || strlen(ecs_byte_str) != (size_t)sa->ecs_len * 2U)
        {
            status = SADB_INVALID_SA_FIELD_VALUE;
        }
        else
        {
            status = convert_hexstring_to_byte_array(ecs_byte_str, &sa->ecs, sa->ecs_len);
        }
    }
    if (status == CRYPTO_LIB_SUCCESS && sa->acs_len > 0)
    {
        if (acs_byte_str == NULL || strlen(acs_byte_str) != (size_t)sa->acs_len * 2U)
        {
            status = SADB_INVALID_SA_FIELD_VALUE;
        }
        else
        {
            status = convert_hexstring_to_byte_array(acs_byte_str, &sa->acs, sa->acs_len);
        }
    }

    if (status != CRYPTO_LIB_SUCCESS)
    {
        status = SADB_INVALID_SA_FIELD_VALUE;
        mc_if->mc_log(status);
        free(sa);
        mysql_free_result(result);
        return status;
    }

    // arsnw_len is not necessary for mariadb interface, putty dummy/default value for prints.
    sa->arsnw_len = 1;

#ifdef DEBUG
    printf("Parsed SA from SQL Query:\n");
    Crypto_saPrint(sa);
#endif

    *security_association = sa;
    mysql_free_result(result);

    return status;
}

static int32_t convert_hexstring_to_byte_array(char *source_str, uint8_t *dest_buffer, uint16_t max_len)
{ // https://stackoverflow.com/questions/3408706/hexadecimal-string-to-byte-array-in-c/56247335#56247335
    int          offset;
    unsigned int read_byte;
    uint32_t     data_len = 0;

    if (dest_buffer == NULL || source_str == NULL)
    {
        return CRYPTO_LIB_ERROR;
    }

    uint32_t source_len = (strlen(source_str) / 2);
    if (source_len > max_len)
    {
        return CRYPTO_LIB_ERROR;
    }

    while (sscanf(source_str, " %02x%n", &read_byte, &offset) == 1)
    {
        dest_buffer[data_len++] = read_byte;
        source_str += offset;
    }

    return CRYPTO_LIB_SUCCESS;
}

static void convert_byte_array_to_hexstring(void *src_buffer, size_t buffer_length, char *dest_str)
{
    unsigned char *bytes = src_buffer;

    if (src_buffer != NULL)
    {
        for (size_t i = 0; i < buffer_length; i++)
        {
            uint8_t nib1        = (bytes[i] >> 4) & 0x0F;
            uint8_t nib2        = (bytes[i]) & 0x0F;
            dest_str[i * 2 + 0] = nib1 < 0xA ? '0' + nib1 : 'A' + nib1 - 0xA;
            dest_str[i * 2 + 1] = nib2 < 0xA ? '0' + nib2 : 'A' + nib2 - 0xA;
        }
        dest_str[buffer_length * 2] = '\0';
    }
}

static int32_t finish_with_error_hard(MYSQL **con_loc, int err)
{
    fprintf(stderr, "%s\n", mysql_error(*con_loc));
    mysql_close(*con_loc);
    *con_loc = NULL;
    return err;
}

static int32_t finish_with_error_soft(MYSQL **con_loc, int err)
{
    fprintf(stderr, "%s\n", mysql_error(*con_loc));
    return err;
}
