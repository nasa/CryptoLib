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

#include "shared_util.h"

// temp debug, remove later.
#include <string.h>

#ifdef CRYPTO_TEST_WORK_DIR
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

int crypto_test_enter_work_directory(void)
{
    int directory = open(CRYPTO_TEST_WORK_DIR, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (directory < 0)
    {
        perror(CRYPTO_TEST_WORK_DIR);
        return -1;
    }

    struct stat info;
    if (fstat(directory, &info) != 0 || info.st_uid != geteuid() || (info.st_mode & (S_IRWXG | S_IRWXO)))
    {
        fprintf(stderr, "Expected a private test working directory at %s\n", CRYPTO_TEST_WORK_DIR);
        close(directory);
        return -1;
    }

    int status = fchdir(directory);
    if (status != 0)
    {
        perror(CRYPTO_TEST_WORK_DIR);
    }
    close(directory);
    return status;
}
#endif

/**
 * @brief Function:  c_read_file
 * Reads a file from disk into a char * buffer.
 * @param f_name: const char*, file name & path to be read
 * @param f_size: long*
 * @return malloc'd char* containing the contents of the buffer.
 * @note This buffer is NOT null terminated and must be free()'d.
 **/
char *c_read_file(const char *f_name, long *f_size)
{
    char *buffer = 0;
    long  length;
    FILE *f = fopen(f_name, "rb");
    if (f)
    {
        fseek(f, 0, SEEK_END);
        length = ftell(f);
        fseek(f, 0, SEEK_SET);
        buffer = malloc(length);
        if (buffer)
        {
            fread(buffer, 1, length, f);
        }
        fclose(f);
    }
    if (buffer)
    {
        *f_size = length;
        debug_printf("Buffer Length:%lu\n", length);
        return buffer;
    }
    else
    {
        return NULL;
    }
}

/**
 * @brief Function: convert_hexstring_to_byte_array
 * Converts hexstring based character array to a byte array
 * @param source_str: char*, The source character array in hex format to be converted
 * @param dest_buffer: uint8*, The destination char array from which the hex array will be converted to bytes
 * @return int length of dest_buffer
 **/
int32_t convert_hexstring_to_byte_array(char *source_str, char *dest_buffer)
{ // https://stackoverflow.com/questions/3408706/hexadecimal-string-to-byte-array-in-c/56247335#56247335
    int          offset;
    unsigned int read_byte;
    uint32_t     data_len = 0;

    while (sscanf(source_str, " %02x%n", &read_byte, &offset) == 1)
    {
        dest_buffer[data_len++] = read_byte;
        source_str += offset;
    }
    return data_len;
}

/**
 * @brief Function: hex_conversion
 * Makes use of the convert_hexstring_to_byte_array(char* source_str, char* dest_buffer) function to malloc the
 *appropiate destination buffer As well as to make the function call as well.
 * @param buffer_h: char*, The incoming hexstyle character array.
 * @param buffer_b: uint**, The resulting byte array.
 * @param buffer_b_length: int*, The resulting length of the new buffer_b array.
 * @note buffer_b is not null terminated, and must be free()'d by the user.
 **/
void hex_conversion(char *buffer_h, char **buffer_b, int *buffer_b_length)
{
    // Convert input plaintext
    uint16_t dest_len = (strlen(buffer_h) / 2);
    *buffer_b         = (char *)malloc(dest_len * sizeof(char));
    *buffer_b_length  = convert_hexstring_to_byte_array(buffer_h, *buffer_b);
}

#ifdef DEBUG
/**
 * @brief Function: debug_printf
 * Formatted debug print statement
 **/
void debug_printf(const char *format, ...)
{
    va_list args;
    fprintf(stderr, "DEBUG - ");
    va_start(args, format);
    vfprintf(stderr, format, args);
    va_end(args);
}
#else
void debug_printf(const char *format, ...)
{
    format = format; // TODO - is this function / argument necessary?
    // Do nothing, DEBUG preprocessor disabled.
}
#endif

#ifdef DEBUG
/**
 * @brief Function: debug_hexprintf
 * Used to print hexlike byte array.
 * @param bin_data: char*, Incoming Binary data
 * @param size_bin_data: int, Size of bin_data
 **/
void debug_hexprintf(const char *bin_data, int size_bin_data)
{
    // https://stackoverflow.com/questions/6357031/how-do-you-convert-a-byte-array-to-a-hexadecimal-string-in-c
    // https://stackoverflow.com/questions/5040920/converting-from-signed-char-to-unsigned-char-and-back-again
    char *u_bin_data = (char *)bin_data;
    char  output[(size_bin_data * 2) + 1];
    char *ptr = &output[0];
    int   i;
    for (i = 0; i < size_bin_data; i++)
    {
        ptr += sprintf(ptr, "%02X", u_bin_data[i]);
    }
    debug_printf("%s\n", output);
}
#else
void debug_hexprintf(const char *bin_data, int size_bin_data)
{
    // TODO - is this function / argument necessary?
    bin_data      = bin_data;
    size_bin_data = size_bin_data;
    // Do nothing, DEBUG preprocessor disabled.
}
#endif
