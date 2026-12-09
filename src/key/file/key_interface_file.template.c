/* File-backed symmetric keys. The armor is CryptoLib-specific, not PKCS#8. */
#include "crypto.h"

static struct
{
    char     path[KEY_FILE_PATH_MAX];
    uint32_t expected_len;
    uint8_t  state;
} mappings[NUM_KEYS];
static crypto_key_t keys[NUM_KEYS];
static uint8_t      ready;

static void wipe(void *buffer, size_t size)
{
    volatile uint8_t *p = buffer;
    while (size-- > 0)
        *p++ = 0;
}

int32_t Crypto_Clear_Key_File_Config(void)
{
    if (ready)
        return CRYPTO_LIB_ERR_KEY_FILE_CONFIG;
    wipe(mappings, sizeof(mappings));
    return CRYPTO_LIB_SUCCESS;
}

int32_t Crypto_Config_Key_File(uint32_t key_id, const char *path, uint32_t expected_key_len, uint8_t key_state)
{
    if (ready || key_id >= NUM_KEYS || path == NULL || expected_key_len == 0 || expected_key_len > KEY_SIZE ||
        (key_state != KEY_PREACTIVE && key_state != KEY_ACTIVE && key_state != KEY_DEACTIVATED))
        return CRYPTO_LIB_ERR_KEY_FILE_CONFIG;
    size_t len = 0;
    while (len < KEY_FILE_PATH_MAX && path[len] != '\0')
        ++len;
    if (len == 0 || len == KEY_FILE_PATH_MAX || mappings[key_id].expected_len != 0)
        return CRYPTO_LIB_ERR_KEY_FILE_CONFIG;
    memcpy(mappings[key_id].path, path, len + 1);
    mappings[key_id].expected_len = expected_key_len;
    mappings[key_id].state        = key_state;
    return CRYPTO_LIB_SUCCESS;
}

static int whitespace(uint8_t c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static int b64_value(uint8_t c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '+')
        return 62;
    if (c == '/')
        return 63;
    if (c == '=')
        return -2;
    return -1;
}

static int32_t decode_key(const uint8_t *input, size_t size, uint32_t id)
{
    static const char begin[] = "-----BEGIN CRYPTOLIB SYMMETRIC KEY-----";
    static const char end[]   = "-----END CRYPTOLIB SYMMETRIC KEY-----";
    size_t            pos     = 0;
    size_t            written = 0;
    int               padded  = 0;
    while (pos < size && whitespace(input[pos]))
        ++pos;
    if (size - pos < sizeof(begin) - 1 || memcmp(input + pos, begin, sizeof(begin) - 1) != 0)
        return CRYPTO_LIB_ERR_KEY_FILE_FORMAT;
    pos += sizeof(begin) - 1;
    if (pos == size || (input[pos] != '\r' && input[pos] != '\n'))
        return CRYPTO_LIB_ERR_KEY_FILE_FORMAT;
    for (;;)
    {
        int q[4];
        while (pos < size && whitespace(input[pos]))
            ++pos;
        if (pos == size)
            return CRYPTO_LIB_ERR_KEY_FILE_FORMAT;
        if (input[pos] == '-')
            break;
        if (padded)
            return CRYPTO_LIB_ERR_KEY_FILE_FORMAT;
        for (size_t i = 0; i < 4; ++i)
        {
            while (pos < size && whitespace(input[pos]))
                ++pos;
            if (pos == size || (q[i] = b64_value(input[pos++])) == -1)
                return CRYPTO_LIB_ERR_KEY_FILE_FORMAT;
        }
        if (q[0] < 0 || q[1] < 0 || (q[2] == -2 && q[3] != -2) || (q[2] == -2 && (q[1] & 15) != 0) ||
            (q[2] >= 0 && q[3] == -2 && (q[2] & 3) != 0))
            return CRYPTO_LIB_ERR_KEY_FILE_FORMAT;
        size_t count = q[2] == -2 ? 1U : (q[3] == -2 ? 2U : 3U);
        if (written + count > mappings[id].expected_len)
            return CRYPTO_LIB_ERR_KEY_FILE_FORMAT;
        keys[id].value[written++] = (uint8_t)((q[0] << 2) | (q[1] >> 4));
        if (count > 1)
            keys[id].value[written++] = (uint8_t)((q[1] << 4) | (q[2] >> 2));
        if (count > 2)
            keys[id].value[written++] = (uint8_t)((q[2] << 6) | q[3]);
        padded = count != 3;
    }
    if (written != mappings[id].expected_len || size - pos < sizeof(end) - 1 ||
        memcmp(input + pos, end, sizeof(end) - 1) != 0)
        return CRYPTO_LIB_ERR_KEY_FILE_FORMAT;
    pos += sizeof(end) - 1;
    while (pos < size && whitespace(input[pos]))
        ++pos;
    if (pos != size)
        return CRYPTO_LIB_ERR_KEY_FILE_FORMAT;
    keys[id].key_len   = (uint32_t)written;
    keys[id].key_state = mappings[id].state;
    return CRYPTO_LIB_SUCCESS;
}

static int32_t load_key(uint32_t id)
{
    /* One extra byte detects oversized files without unbounded reads. */
    static uint8_t buffer[KEY_FILE_MAX_BYTES + 1];
    FILE          *file = fopen(mappings[id].path, "rb");
    if (file == NULL)
        return CRYPTO_LIB_ERR_KEY_FILE_IO;
    size_t  size        = fread(buffer, 1, sizeof(buffer), file);
    int     read_error  = ferror(file);
    int     close_error = fclose(file);
    int32_t status;
    if (read_error || close_error != 0)
        status = CRYPTO_LIB_ERR_KEY_FILE_IO;
    else if (size > KEY_FILE_MAX_BYTES)
        status = CRYPTO_LIB_ERR_KEY_FILE_FORMAT;
    else
        status = decode_key(buffer, size, id);
    wipe(buffer, sizeof(buffer));
    return status;
}

static crypto_key_t *get_key(uint32_t key_id)
{
    if (!ready || key_id >= NUM_KEYS || mappings[key_id].expected_len == 0)
        return NULL;
    return &keys[key_id];
}

static int32_t key_init(void)
{
    uint32_t loaded = 0;
    if (ready)
        return CRYPTO_LIB_ERR_KEY_FILE_CONFIG;
    wipe(keys, sizeof(keys));
    for (uint32_t id = 0; id < NUM_KEYS; ++id)
    {
        if (mappings[id].expected_len == 0)
            continue;
        int32_t status = load_key(id);
        if (status != CRYPTO_LIB_SUCCESS)
        {
            wipe(keys, sizeof(keys));
            return status;
        }
        ++loaded;
    }
    if (loaded == 0)
        return CRYPTO_LIB_ERR_KEY_FILE_CONFIG;
    ready = 1;
    return CRYPTO_LIB_SUCCESS;
}

static int32_t key_shutdown(void)
{
    ready = 0;
    wipe(keys, sizeof(keys));
    wipe(mappings, sizeof(mappings));
    return CRYPTO_LIB_SUCCESS;
}

KeyInterface get_key_interface_file(void)
{
    static KeyInterfaceStruct interface = {get_key, key_init, key_shutdown};
    return &interface;
}
