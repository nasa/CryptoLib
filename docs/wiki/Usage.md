# Using CryptoLib

Include `crypto.h` and link the application with `libcryptolib.so`. The declarations in `include/crypto.h` are authoritative; the signatures below match the current header.

## Lifecycle

A normal application performs these steps:

1. Configure the global service implementations with `Crypto_Config_CryptoLib`.
2. Configure each frame family the application uses.
3. Register managed parameters for every supported Global Virtual Channel Identifier (GVCID).
4. Configure external services such as MariaDB, KMC, or CAM when selected.
5. Call `Crypto_Init` and check its return value.
6. Apply or process security.
7. Call `Crypto_Shutdown` during application cleanup.

Do not use the `Crypto_Init_*_Unit_Test` helpers in application code. They install test-specific configuration and Security Associations.

### Minimal TC initialization example

```c
#include "crypto.h"

int32_t status;

status = Crypto_Config_CryptoLib(
    KEY_TYPE_INTERNAL,
    MC_TYPE_INTERNAL,
    SA_TYPE_INMEMORY,
    CRYPTOGRAPHY_TYPE_LIBGCRYPT,
    IV_INTERNAL);

if (status == CRYPTO_LIB_SUCCESS)
{
    status = Crypto_Config_TC(
        CRYPTO_TC_CREATE_FECF_TRUE,
        TC_PROCESS_SDLS_PDUS_TRUE,
        TC_HAS_PUS_HDR,
        TC_IGNORE_ANTI_REPLAY_FALSE,
        TC_IGNORE_SA_STATE_FALSE,
        TC_UNIQUE_SA_PER_MAP_ID_TRUE,
        TC_CHECK_FECF_TRUE,
        0x3F,
        SA_INCREMENT_NONTRANSMITTED_IV_TRUE);
}

TCGvcidManagedParameters_t tc_mp = {
    .tfvn = 0,
    .scid = 3,
    .vcid = 0,
    .has_fecf = TC_HAS_FECF,
    .has_segmentation_hdr = TC_HAS_SEGMENT_HDRS,
    .max_frame_size = 1024,
    .set_flag = 1,
};

if (status == CRYPTO_LIB_SUCCESS)
{
    status = Crypto_Config_Add_TC_Gvcid_Managed_Parameters(tc_mp);
}
if (status == CRYPTO_LIB_SUCCESS)
{
    status = Crypto_Init();
}
```

Register TM and AOS channels with `Crypto_Config_Add_TM_Gvcid_Managed_Parameters` and `Crypto_Config_Add_AOS_Gvcid_Managed_Parameters`. Their structures also describe frame-specific fields such as OCF presence, AOS FHEC, and AOS insert-zone length.

## Configuration APIs

```c
int32_t Crypto_Config_CryptoLib(
    uint8_t key_type, uint8_t mc_type, uint8_t sa_type,
    uint8_t cryptography_type, uint8_t iv_type);

int32_t Crypto_Config_TC(
    uint8_t crypto_create_fecf, uint8_t process_sdls_pdus,
    uint8_t has_pus_hdr, uint8_t ignore_anti_replay,
    uint8_t ignore_sa_state, uint8_t unique_sa_per_mapid,
    uint8_t crypto_check_fecf, uint8_t vcid_bitmask,
    uint8_t crypto_increment_nontransmitted_iv);

int32_t Crypto_Config_TM(
    uint8_t crypto_create_fecf, uint8_t ignore_anti_replay,
    uint8_t crypto_check_fecf, uint8_t vcid_bitmask,
    uint8_t crypto_increment_nontransmitted_iv);

int32_t Crypto_Config_AOS(
    uint8_t crypto_create_fecf, uint8_t ignore_anti_replay,
    uint8_t crypto_check_fecf, uint8_t vcid_bitmask,
    uint8_t crypto_increment_nontransmitted_iv);
```

External-service builds additionally use:

- `Crypto_Config_MariaDB` for the MariaDB SA database and its TLS/mTLS settings.
- `Crypto_Config_Kmc_Crypto_Service` for the KMC endpoint and TLS/mTLS settings.
- `Crypto_Config_Cam` for Common Access Manager login and cookie settings.
- `Crypto_Init_With_Configs` when an application already owns populated configuration structures.

Configuration strings and structures must remain valid for as long as the selected implementation uses them. Always check every configuration and initialization return code.

## File-backed symmetric keys

Build with `-DKEY_FILE=ON` and select `KEY_TYPE_FILE` in `Crypto_Config_CryptoLib`. The backend is independent of
the cryptography backend and supports frame encryption and authentication keys. Configure each numeric key ID
before calling `Crypto_Init`, then set the SA's `ekid`/`akid` to the appropriate configured IDs:

```c
status = Crypto_Config_CryptoLib(KEY_TYPE_FILE, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY,
                                CRYPTOGRAPHY_TYPE_LIBGCRYPT, IV_INTERNAL);
if (status == CRYPTO_LIB_SUCCESS)
    status = Crypto_Config_Key_File(7, "/etc/cryptolib/keys/frame-key.pem", 32, KEY_ACTIVE);
/* Configure frame families and managed parameters, then check Crypto_Init(). */
```

Each file contains exactly one block in this project-specific format:

```text
-----BEGIN CRYPTOLIB SYMMETRIC KEY-----
<Base64-encoded raw key bytes>
-----END CRYPTOLIB SYMMETRIC KEY-----
```

This is PEM-style armor, not PKCS#8, an asymmetric private key, or an encrypted key container. Provision the raw
key bytes securely and restrict access to the files (for example, owner-only read permissions). Do not use the
literal placeholder above as file content. For an existing binary key, `base64` can generate the block body.

`Crypto_Config_Key_File(key_id, path, expected_key_len, key_state)` copies the path and records the expected
decoded length and state. IDs must be below `NUM_KEYS`; duplicate IDs are rejected. States may be `KEY_PREACTIVE`,
`KEY_ACTIVE`, or `KEY_DEACTIVATED`. Decoded lengths may be 1 through `KEY_SIZE` bytes, but must also match the
selected frame algorithm (32 bytes for AES-256). Paths must fit in `KEY_FILE_PATH_MAX` bytes including the final
NUL; files may contain at most `KEY_FILE_MAX_BYTES` bytes, including armor and whitespace.

The loader accepts LF/CRLF and spaces or tabs in the Base64 text, requires canonical Base64 padding, and rejects
extra blocks or trailing non-whitespace. Missing/unreadable files return `CRYPTO_LIB_ERR_KEY_FILE_IO`;
malformed/oversized files or decoded length mismatches return `CRYPTO_LIB_ERR_KEY_FILE_FORMAT`. Invalid mappings,
an empty configuration, or configuration changes while initialized return `CRYPTO_LIB_ERR_KEY_FILE_CONFIG`.

Initialization loads all configured keys into a static keyring. If any load fails, no keys become available and
loaded bytes are wiped. The configuration remains available for retry after correcting the files. Lookups perform
no file I/O; changes on disk take effect only after shutdown, reconfiguration, and initialization. Shutdown wipes
the keyring and clears all mappings. `Crypto_Clear_Key_File_Config()` clears mappings before initialization or
after failed initialization. Initialization, shutdown, and configuration changes require external serialization.

## Security Association service types

The active SA determines the service from its `est` and `ast` flags:

| `est` | `ast` | Service |
| --- | --- | --- |
| 0 | 0 | Clear/plaintext |
| 0 | 1 | Authentication only |
| 1 | 0 | Encryption only |
| 1 | 1 | Authenticated encryption |

The SA also selects algorithms, keys, transmitted IV/sequence-number lengths, anti-replay window, authentication tag length, and GVCID mapping.

For AEAD algorithms such as AES-GCM, use authenticated encryption when anti-replay persistence is enabled. Encryption-only AEAD frames do not authenticate their received IV; CryptoLib rejects that SA configuration when anti-replay enforcement is active. If an application explicitly disables anti-replay for encryption-only processing, the received IV is not persisted as trusted replay state.

## Telecommand APIs

### Apply security

```c
int32_t Crypto_TC_ApplySecurity(
    const uint8_t *p_in_frame,
    const uint16_t in_frame_length,
    uint8_t **pp_enc_frame,
    uint16_t *p_enc_frame_len);
```

The input must be a complete TC transfer frame matching a registered GVCID and an operational SA. On success, `*pp_enc_frame` points to a newly allocated secured frame and `*p_enc_frame_len` contains its length. The caller owns that allocation and must release it with `free`.

`Crypto_TC_ApplySecurity_Cam` has the same behavior and accepts an additional CAM cookie string.

### Process security

```c
int32_t Crypto_TC_ProcessSecurity(
    uint8_t *ingest,
    int *len_ingest,
    TC_t *tc_sdls_processed_frame);
```

The caller supplies the secured frame, its length, and allocated `TC_t` output storage. On success, the output structure contains the parsed primary header, security header/trailer, recovered PDU, and PDU length. Processing validates configured frame properties, the SA, FECF, authentication data, and replay counters as applicable.

`Crypto_TC_ProcessSecurity_Cam` accepts an additional CAM cookie string.

## Telemetry APIs

### Apply security in place

```c
int32_t Crypto_TM_ApplySecurity(
    uint8_t *pTfBuffer,
    uint16_t len_ingest);
```

TM security is applied in place. `pTfBuffer` points to the transfer-frame buffer and `len_ingest` is the current frame length. The standard API treats the writable capacity as equal to `len_ingest` and returns `CRYPTO_LIB_ERR_BUFFER_SIZE` if processing would require more space.

When the caller has allocated additional space, primarily for CBC padding, use the capacity-aware variant:

```c
int32_t Crypto_TM_ApplySecurity_WithCapacity(
    uint8_t *pTfBuffer,
    uint16_t len_ingest,
    uint16_t buffer_capacity);
```

`buffer_capacity` is the total writable size of `pTfBuffer`.

### Process security

```c
int32_t Crypto_TM_ProcessSecurity(
    uint8_t *p_ingest,
    uint16_t len_ingest,
    TM_t *pp_processed_frame,
    uint16_t *p_decrypted_length);
```

The caller provides allocated `TM_t` output storage. On success, `p_decrypted_length` reports the recovered frame/PDU length represented by the processed output.

## AOS APIs

### Apply security in place

```c
int32_t Crypto_AOS_ApplySecurity(
    uint8_t *pTfBuffer,
    uint16_t len_ingest);
```

AOS security is applied in place. `pTfBuffer` points to the transfer-frame buffer and `len_ingest` is the current frame length. The standard API treats the writable capacity as equal to `len_ingest` and returns `CRYPTO_LIB_ERR_BUFFER_SIZE` if processing would require more space.

When the caller has allocated additional space, primarily for CBC padding, use the capacity-aware variant:

```c
int32_t Crypto_AOS_ApplySecurity_WithCapacity(
    uint8_t *pTfBuffer,
    uint16_t len_ingest,
    uint16_t buffer_capacity);
```

`buffer_capacity` is the total writable size of `pTfBuffer`.

### Process security

```c
int32_t Crypto_AOS_ProcessSecurity(
    uint8_t *p_ingest,
    uint16_t len_ingest,
    AOS_t *pp_processed_frame,
    uint16_t *p_decrypted_length);
```

The caller provides allocated `AOS_t` output storage. Managed parameters determine optional AOS fields such as FHEC, insert zone, OCF, and FECF.

When FHEC is present, reception can correct up to two Reed–Solomon symbols in the protected header and parity fields before checking the frame CRC and SDLS security. The returned header contains the corrected values and the input buffer retains the received bytes.

For deployments with both protected and unprotected physical links, call `Crypto_AOS_ProcessSecurity_WithFHEC` with the same arguments plus `AOS_HAS_FHEC` or `AOS_NO_FHEC` from the receiving physical link. This lets CryptoLib correct a damaged channel ID even if it resembles a configured channel with a different FHEC setting. The corrected channel's managed parameters must agree with the supplied setting.

## Shared state and receive metadata

With `MULTITHREADED=ON`, the public TC, TM, and AOS apply and process calls serialize frame transactions within each library process. This covers the shared managed parameters, nonce and replay-counter changes, and persistence. In the default `MULTITHREADED=OFF` build, callers must prevent overlapping CryptoLib calls, including calls from interrupt contexts. The core library uses pthread only in the threaded build. Selected backends can have their own platform requirements.

Complete initialization and configuration before starting frame workers, and stop those workers before shutdown or reconfiguration. Direct access to the backend interfaces and mutable SA pointers requires application serialization. Use a single writer per SA store, and avoid reentering frame APIs from backend callbacks.

TM and AOS return received OCF bytes as link metadata in the processed trailer. SDLS authentication does not cover these bytes. Only call `Crypto_Set_FSR_From_OCF` with report bytes from a trusted source.

KMC and CAM HTTP transfers share a 30-second budget per crypto operation, including authentication retries, with up to 5 seconds for each connection. The backend requires a libcurl build with asynchronous DNS.

## Errors and cleanup

Every public operation returns `CRYPTO_LIB_SUCCESS` or a value declared in `include/crypto_error.h`. A symbolic name can be obtained with:

```c
char *Crypto_Get_Error_Code_Enum_String(int32_t crypto_error_code);
```

Call `Crypto_Shutdown()` after use to close selected interfaces and free library-owned configuration resources. Application-owned input/output buffers remain the application's responsibility.

## Extended Procedures

Build with `-DCRYPTO_EPROC=ON` to include SDLS Extended Procedures. The build emits a warning because this feature remains incomplete and is not fully tested; it should not be treated as operationally mature.
