/* Local KMC response tests: no service or credentials required. */
#define http_headers_list test_http_headers_list
#include "../../src/crypto/kmc/cryptography_interface_kmc_crypto_service.template.c"
#include "utest.h"

UTEST(KMC_RESPONSE_BOUNDS, FIELD_AND_COPY_BOUNDS)
{
    const char *responses[] = {"[\"metadata\"]", "{\"metadata\":\"ok\",\"httpCode\":200}",
                               "{\"extension\":{\"metadata\":\"nested\"},\"httpCode\":200}",
                               "{\"extension\":\"metadata\"}"};
    for (size_t n = 0; n < sizeof(responses) / sizeof(responses[0]); ++n)
    {
        jsmn_parser parser;
        jsmntok_t   tokens[64];
        jsmn_init(&parser);
        int count = jsmn_parse(&parser, responses[n], strlen(responses[n]), tokens, 64);
        ASSERT_TRUE(count > 0);
        ASSERT_TRUE(kmc_valid_response(responses[n], tokens, count) == (n != 0));
        ASSERT_TRUE(!kmc_response_field(responses[n], tokens, count, count - 1));
        if (n == 1)
            ASSERT_TRUE(kmc_response_field(responses[n], tokens, count, 1));
        if (n == 2)
            ASSERT_TRUE(!kmc_response_field(responses[n], tokens, count, 3));
    }
    /* Real KMC responses place httpCode under status, while result stays at
     * the root. Unrelated nested httpCode/result lookalikes must be ignored. */
    const char *status_responses[] = {"{\"status\":{\"httpCode\":200,\"reason\":\"OK\"},\"result\":true}",
                                      "{\"result\":true,\"status\":{\"reason\":\"OK\",\"httpCode\":200}}",
                                      "{\"extension\":{\"httpCode\":200,\"result\":true}}",
                                      "{\"extension\":{\"status\":{\"httpCode\":200}}}",
                                      "{\"status\":[{\"httpCode\":200}]}"};
    for (size_t n = 0; n < sizeof(status_responses) / sizeof(status_responses[0]); ++n)
    {
        jsmn_parser parser;
        jsmntok_t   tokens[64];
        const char *json = status_responses[n];
        jsmn_init(&parser);
        int count = jsmn_parse(&parser, json, strlen(json), tokens, 64);
        ASSERT_TRUE(kmc_valid_response(json, tokens, count));
        int found_status = 0, found_result = 0;
        for (int i = 1; i < count; ++i)
        {
            if (!kmc_response_field(json, tokens, count, i))
                continue;
            if (jsoneq(json, &tokens[i], "httpCode") == 0)
                found_status++;
            if (jsoneq(json, &tokens[i], "result") == 0)
                found_result++;
        }
        ASSERT_TRUE(found_status == (n < 2));
        ASSERT_TRUE(found_result == (n < 2));
    }
    char segment[257];
    {
        const char *multiple_roots = "{}{\"httpCode\":200,\"result\":true}";
        jsmn_parser parser;
        jsmntok_t   tokens[64];
        jsmn_init(&parser);
        int count = jsmn_parse(&parser, multiple_roots, strlen(multiple_roots), tokens, 64);
        ASSERT_TRUE(count > 0);
        for (int i = 1; i < count; ++i)
            ASSERT_TRUE(!kmc_response_field(multiple_roots, tokens, count, i));
    }
    char destination[256];
    memset(segment, 'A', sizeof(segment));
    segment[256] = 0;
    ASSERT_TRUE(!kmc_copy_metadata(destination, sizeof(destination), segment));
    segment[255] = 0;
    ASSERT_TRUE(kmc_copy_metadata(destination, sizeof(destination), segment));
    ASSERT_TRUE(destination[255] == 0);
    uint8_t decoded[16] = {1};
    uint8_t mac[16]     = {0};
    ASSERT_TRUE(!kmc_copy_icv(mac, sizeof(mac), decoded, 0));
    ASSERT_TRUE(!kmc_copy_icv(mac, sizeof(mac), decoded, 15));
    ASSERT_TRUE(!kmc_copy_icv(mac, sizeof(mac), decoded, 17));
    ASSERT_TRUE(kmc_copy_icv(mac, sizeof(mac), decoded, 16));
    ASSERT_TRUE(mac[0] == 1);
}

UTEST(KMC_RESPONSE_BOUNDS, VERIFICATION_REQUIRES_BOOLEAN_TRUE)
{
    const char *responses[] = {"{\"status\":{\"httpCode\":200},\"result\":true}",
                               "{\"result\":true,\"status\":{\"httpCode\":200}}",
                               "{\"status\":{\"httpCode\":200}}",
                               "{\"status\":{\"httpCode\":200},\"result\":false}",
                               "{\"status\":{\"httpCode\":200},\"result\":\"true\"}",
                               "{\"status\":{\"httpCode\":200},\"result\":null}",
                               "{\"status\":{\"httpCode\":200},\"result\":{}}",
                               "{\"status\":{\"httpCode\":200,\"result\":true}}",
                               "{\"result\":true,\"result\":true}",
                               "{\"result\":{},\"result\":true}",
                               "{\"result\":true,\"result\":}",
                               "{\"result\":}"};
    for (size_t n = 0; n < sizeof(responses) / sizeof(responses[0]); ++n)
    {
        jsmn_parser parser;
        jsmntok_t   tokens[64];
        jsmn_init(&parser);
        int count = jsmn_parse(&parser, responses[n], strlen(responses[n]), tokens, 64);
        ASSERT_TRUE(count > 0);
        ASSERT_EQ((int)(n < 2), kmc_verified_result(responses[n], tokens, count));
    }
}

UTEST(KMC_RESPONSE_BOUNDS, DUPLICATE_FIELDS_REJECTED_BEFORE_ALLOCATION)
{
    const char *responses[] = {"{\"metadata\":\"ok\",\"base64ciphertext\":\"AA==\"}",
                               "{\"base64cleartext\":\"AA==\",\"status\":{\"httpCode\":200}}",
                               "{\"metadata\":\"first\",\"metadata\":\"second\"}",
                               "{\"base64ciphertext\":\"AA==\",\"base64ciphertext\":\"AA==\"}",
                               "{\"base64cleartext\":\"AA==\",\"base64cleartext\":\"AA==\"}",
                               "{\"result\":true,\"result\":false}",
                               "{\"status\":{\"httpCode\":200},\"httpCode\":200}"};
    for (size_t n = 0; n < sizeof(responses) / sizeof(responses[0]); ++n)
    {
        jsmn_parser parser;
        jsmntok_t   tokens[64];
        jsmn_init(&parser);
        int count = jsmn_parse(&parser, responses[n], strlen(responses[n]), tokens, 64);
        ASSERT_TRUE(count > 0);
        ASSERT_EQ((int)(n < 2), kmc_valid_response(responses[n], tokens, count));
    }
}

UTEST(KMC_RESPONSE_BOUNDS, HTTP_DEADLINES_AFTER_HANDLE_RESET)
{
    CURL *handle = curl_easy_init();
    ASSERT_TRUE(handle != NULL);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, kmc_set_http_timeout(handle, KMC_HTTP_BUDGET_MS));
    curl_easy_reset(handle);
    ASSERT_EQ(CRYPTO_LIB_SUCCESS, kmc_set_http_timeout(handle, 50));
    ASSERT_EQ(CRYPTOGRAPHY_KMC_HTTP_TIMEOUT, kmc_set_http_timeout(handle, 0));
    ASSERT_EQ(CRYPTOGRAPHY_KMC_HTTP_TIMEOUT, kmc_set_http_timeout(handle, -1));
    curl_easy_cleanup(handle);
}

UTEST_MAIN();
