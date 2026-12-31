# Environment and building

## Requirements

CryptoLib requires CMake 3.14 or newer, a C compiler with GCC/Clang cleanup-attribute support, and the development libraries for the selected modules.

For the standard libgcrypt build on Ubuntu, the core packages are:

```text
build-essential cmake libgcrypt20-dev
```

Additional features require additional dependencies:

| Feature | Dependency |
| --- | --- |
| KMC Crypto Service | libcurl development files |
| MariaDB SA database | MariaDB client development files and `mysql_config` |
| wolfSSL backend | wolfSSL built with the required AES modes |
| Coverage | `lcov`/`gcov` |
| Documentation | Python, Sphinx 8+, MyST Parser, Read the Docs theme |
| Fuzzing | AFL++ toolchain |

`support/Dockerfile` is the maintained Ubuntu environment definition. It includes the build, test, documentation, wolfSSL, and fuzzing dependencies used by the project.

## Recommended local build

Use an out-of-source build. CMake options default to `OFF`, so explicitly select the modules needed by the application.

```bash
cmake -S . -B build \
  -DCRYPTO_LIBGCRYPT=ON \
  -DKEY_INTERNAL=ON \
  -DMC_INTERNAL=ON \
  -DSA_INTERNAL=ON
cmake --build build
```

The shared library is produced as `build/libcryptolib.so`. Without `SYSTEM_INSTALL`, the default standalone install prefix is `./install`:

```bash
cmake --install build
```

Set `-DSYSTEM_INSTALL=ON` to use CMake's normal system prefix, or set `-DCMAKE_INSTALL_PREFIX=/path` explicitly.

### OpenSSL

Enable `-DCRYPTO_OPENSSL=ON` with OpenSSL 3.0 or newer (`libssl-dev` on Ubuntu). Set
`-DOPENSSL_ROOT_DIR=/path/to/openssl` for a separate installation. Select `CRYPTOGRAPHY_TYPE_OPENSSL`
in `Crypto_Config_CryptoLib` with `IV_INTERNAL`. The convenience initializers use OpenSSL when enabled
without libgcrypt. When both are built, they use libgcrypt.

Run `make openssl` to build and test with OpenSSL. The script accepts additional CMake arguments,
for example `./support/scripts/build_openssl.sh -DOPENSSL_ROOT_DIR=/path/to/openssl -DMULTITHREADED=OFF`.

The backend supports AES-256-GCM, AES-256-CBC, AES-256-CCM, AES-256-GCM-SIV, AES-256-CMAC,
HMAC-SHA-256 and HMAC-SHA-512, subject to provider availability. CCM and GCM-SIV require authentication.
CBC accepts 16-byte IVs and zero-extends legacy 12-byte IVs to 16 bytes.

Configure OpenSSL providers and default properties in the application or its OpenSSL configuration.
When the active OpenSSL context enables FIPS mode, the backend requires `fips=yes` for ciphers, MACs,
and their underlying digests or ciphers. Unavailable algorithms return `CRYPTO_LIB_ERR_UNSUPPORTED_ECS`
or `CRYPTO_LIB_ERR_UNSUPPORTED_ACS`. The application owns provider initialization and FIPS configuration.

### Locating wolfSSL

`CRYPTO_WOLFSSL=ON` requires the wolfSSL development headers and library. CMake searches standard installation
prefixes. For a separate installation, pass `-DWOLFSSL_ROOT=/path/to/wolfssl` (the directory containing `include/`
and `lib/` or `lib64/`), or set `CMAKE_PREFIX_PATH`. For separate header and library locations, set
`WOLFSSL_INCLUDE_DIR` to the directory containing `wolfssl/` and `WOLFSSL_LIBRARY` to the full library filename.
The selected include path is also passed to wolfSSL-specific tests.

The helper script accepts these CMake arguments, for example:

```bash
./support/scripts/build_wolf.sh -DWOLFSSL_ROOT=/path/to/wolfssl
```

The ML-KEM proof-of-concept tests additionally require wolfSSL with ML-KEM-1024 and HKDF enabled; an older
installation may support the regular backend without providing `wolfssl/wolfcrypt/wc_mlkem.h`. See
[Testing and validation](Testing_Validation.md#wolfssl-ml-kem-1024-proof-of-concept) for the test requirements.

## Development build and tests

```bash
cmake -S . -B build \
  -DCRYPTO_LIBGCRYPT=ON \
  -DKEY_INTERNAL=ON \
  -DMC_INTERNAL=ON \
  -DSA_INTERNAL=ON \
  -DTEST=ON \
  -DSA_FILE=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

`TEST=ON` enables AddressSanitizer and the CTest targets. `DEBUG=ON` additionally enables the library's verbose protocol/debug macros; it produces substantial output and is not required merely to compile with debug symbols.

The repository-level convenience targets rebuild into `./build`:

```bash
make internal   # libgcrypt + internal key/MC/SA modules and tests
make openssl    # OpenSSL 3 + internal key/MC/SA modules and tests
make kmc        # KMC/MariaDB integration configuration
make wolf       # libgcrypt + wolfSSL, including the optional ML-KEM tests
make ep         # internal build with Extended Procedures
make minimal    # compile with all optional CMake modules disabled
make docs       # build the Sphinx wiki through the project container
make clean      # remove build and generated documentation output
```

These targets invoke scripts under `support/scripts/`. Review a script before using it when local services, credentials, or KMC/MariaDB integration are involved.

## CMake options

All options below default to `OFF` unless a value is supplied.

### Cryptography backends

| Option | Purpose |
| --- | --- |
| `CRYPTO_LIBGCRYPT` | Compile and link the libgcrypt backend |
| `CRYPTO_OPENSSL` | Compile and link the OpenSSL 3 backend |
| `CRYPTO_WOLFSSL` | Compile and link the wolfSSL backend |
| `CRYPTO_KMC` | Compile the HTTP KMC Crypto Service backend |
| `CRYPTO_CUSTOM` | Compile a custom cryptography module |
| `CRYPTO_CUSTOM_PATH` | Path used for the custom cryptography module |

### Key, monitoring, and SA modules

| Option | Purpose |
| --- | --- |
| `KEY_INTERNAL`, `KEY_FILE`, `KEY_KMC`, `KEY_CUSTOM` | Enable key-service implementations |
| `MC_INTERNAL`, `MC_DISABLED`, `MC_CUSTOM` | Enable monitoring/control implementations |
| `SA_INTERNAL`, `SA_MARIADB`, `SA_CUSTOM` | Enable SA database implementations |
| `KEY_CUSTOM_PATH`, `MC_CUSTOM_PATH`, `SA_CUSTOM_PATH` | Custom implementation paths |
| `MC_LOG_CUSTOM_PATH` | Override the internal MC log path |
| `SA_FILE` | Enable persistence of the in-memory SA database |
| `SA_SAVE_DIRECTORY` | Absolute directory for in-memory SA files. The directory must be owned by the process user and writable only by that user. The default is the working directory. |
| `KEY_VALIDATION` | Enable duplicate-key validation |

### Build features

| Option | Purpose |
| --- | --- |
| `TEST` | Build/register unit tests and enable AddressSanitizer |
| `DEBUG` | Enable verbose CryptoLib debug macros |
| `CODECOV` | Add gcov instrumentation and the `gcov` target |
| `ENABLE_FUZZING` | Build the AFL++ fuzz harness |
| `MULTITHREADED` | Enable pthread frame locking and the concurrency test. Defaults to `OFF`. |
| `CRYPTO_EPROC` | Enable experimental SDLS Extended Procedures |
| `SUPPORT` | Build the standalone support executable. Requires `MULTITHREADED=ON`. |
| `STANDALONE_TCP` | Enable standalone TCP support |
| `SYSTEM_INSTALL` | Use the normal CMake system install prefix |
| `KMC_MDB_DB`, `KMC_MDB_RH` | Enable Debian/RHEL KMC-MariaDB integration tests |

The cache values `MAC_SIZE`, `IV_SIZE`, `NUM_SA`, and `NUM_KEYS` override compile-time limits. The four `CRYPTO_*_PORT` values configure standalone TCP ports.

## Documentation build

To build without the project container:

```bash
python3 -m pip install -r docs/wiki/requirements.txt
sphinx-build -W -b html docs/wiki docs/wiki/_build
```

Open `docs/wiki/_build/index.html` after the build completes.
