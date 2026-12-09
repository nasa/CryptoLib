#include "key_interface.h"

KeyInterface get_key_interface_file(void)
{
    return NULL;
}

int32_t Crypto_Config_Key_File(uint32_t key_id, const char *path, uint32_t expected_key_len, uint8_t key_state)
{
    (void)key_id;
    (void)path;
    (void)expected_key_len;
    (void)key_state;
    return CRYPTO_LIB_ERR_KEY_FILE_CONFIG;
}

int32_t Crypto_Clear_Key_File_Config(void)
{
    return CRYPTO_LIB_ERR_KEY_FILE_CONFIG;
}
