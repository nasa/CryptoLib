# Testing and validation

CryptoLib's current automated tests live under `test/` and are registered with CTest by `test/CMakeLists.txt`. Tests are built only when CMake is configured with `-DTEST=ON`.

## Running the standard suite

Configure a libgcrypt/internal-services test build:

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

`TEST=ON` adds AddressSanitizer to the C build. A test run is successful only when every registered CTest exits successfully and reports no sanitizer failure.

Executables are copied to `build/bin`. Run one directly for its detailed assertions, for example:

```bash
./build/bin/ut_tc_process
./build/bin/ut_tm_apply
```

The bundled `utest.h` runner also accepts `--list-tests` to list the cases in an executable.

With `SA_FILE=ON` and the default SA save path, registered internal suites use a private working directory under `build/test/work/` for their fixtures and log. Direct launches use the same directory as CTest. Relative `--output` paths still resolve from the directory where the test was launched.

## Test organization

| Location | Purpose |
| --- | --- |
| `test/unit/` | Protocol, configuration, cryptography, SA persistence, and Extended Procedure unit tests |
| `test/kmc/` | KMC Crypto Service, CAM, MariaDB, Base64, and TC/TM/AOS integration-oriented tests |
| `test/core/` | Shared test utilities |
| `test/include/` | Test runner and test declarations |
| `support/fuzz/` | AFL++ harness and corpus generator |

The standard CTest set covers TC, TM, and AOS apply/process paths, global configuration, common cryptographic helpers, and AES-GCM-SIV. Additional tests are conditional:

- `CRYPTO_EPROC=ON` registers Extended Procedure key-management, SA-management, and monitoring/control tests.
- `SA_FILE=ON` registers SA persistence tests.
- `CRYPTO_OPENSSL=ON` registers `UT_OPENSSL`. Set `CRYPTO_LIBGCRYPT=OFF` to exercise OpenSSL in the shared frame suites.
  The FIPS rejection test uses an isolated OpenSSL context with only the default provider loaded.
- `KEY_FILE=ON` registers file-key loading and validation tests. With libgcrypt or OpenSSL, internal SAs, and internal monitoring
  enabled, the same suite also checks a TM AES-GCM round trip and rejection of inactive or missing keys.
- `KMC_MDB_DB=ON` or `KMC_MDB_RH=ON` registers the KMC/MariaDB test set, including TC, TM, AOS, KMC crypto, MariaDB, and encoding tests.
- `UT_AES_GCM_SIV` requires libgcrypt with wolfSSL disabled. `UT_OPENSSL` exercises GCM-SIV when the provider offers it.

Some source files under `test/kmc/` are intentionally not registered because they require unavailable CAM or mTLS environments. `test/CMakeLists.txt` is the source of truth for the tests executed by CTest.

## What is validated

The unit tests exercise:

- Clear, encryption-only, authentication-only, and authenticated-encryption services.
- TC, TM, and AOS frame parsing and generation.
- FECF, optional frame fields, padding, and buffer-capacity checks.
- IV and ARSN anti-replay windows, rollover, replay rejection, and persistent state updates.
- Key state, key length, SA state, SPI/GVCID/MAP-ID selection, and malformed-frame errors.
- libgcrypt and optional backend integration behavior.
- Known-answer vectors, including NIST-derived AES vectors, where applicable.
- Error paths and regressions for bounds, underflow, and invalid configuration handling.

These tests validate CryptoLib's use of a cryptographic backend; they are not a certification of the backend itself.

## wolfSSL ML-KEM-1024 proof of concept

The optional `ut_wolf_mlkem` executable uses wolfCrypt's standardized ML-KEM-1024 implementation. It requires a
wolfSSL build providing `wolfssl/wolfcrypt/wc_mlkem.h`, ML-KEM-1024 key generation, encapsulation, decapsulation,
and HKDF with SHA-256. Legacy Kyber-only builds are insufficient.

```bash
cmake -S . -B build-wolf-mlkem \
  -DCRYPTO_WOLFSSL=ON \
  -DKEY_INTERNAL=ON \
  -DMC_INTERNAL=ON \
  -DSA_INTERNAL=ON \
  -DTEST=ON \
  -DTEST_WOLFSSL_MLKEM=ON
cmake --build build-wolf-mlkem --target ut_wolf_mlkem
ctest --test-dir build-wolf-mlkem -R '^UT_WOLF_MLKEM$' --output-on-failure
```

Tests cover shared-secret agreement, truncated ciphertext rejection, and ML-KEM's implicit rejection of modified
ciphertexts. Separate TM and AOS cases transport the 1,568-byte public key and ciphertext in AES-256-GCM frames
using a test-only provisioned key, derive matching traffic keys with HKDF-SHA256, and protect a subsequent frame
with those keys. Each frame round trip also checks rejection of a modified GCM tag. Both KEM messages fit in
1,604-byte frames with the selected header, SPI, IV, and tag; this exceeds the current TC frame limit.

The tests use static storage for large buffers and key objects and do not explicitly allocate memory; wolfCrypt
may allocate internally according to its build configuration. This is a test-only demonstration, not a production
rekey protocol, new SDLS algorithm identifier, or change to CryptoLib's public API. Anti-replay checks are disabled
in the fixture to allow its sender and receiver to share one SA. These tests are omitted unless explicitly enabled.

## KMC and MariaDB tests

KMC tests require external services, certificates/credentials, and database state. The `make kmc` target invokes `support/scripts/build_kmc.sh`, which enables both internal and KMC/MariaDB modules and the Debian integration-test definitions.

Do not expect that suite to pass against an arbitrary local environment. Use the matching DCS/KMC environment and review the active configuration before running it. Never commit service credentials, private keys, or generated authentication cookies.

## Coverage

Configure with `-DCODECOV=ON` in addition to `-DTEST=ON`, build, and run:

```bash
cmake --build build --target gcov
```

The current CMake target writes gcov artifacts beneath `build/coverage`. CI also supplies coverage-related compiler flags and uploads generated coverage data.

## Fuzzing

Fuzzing is a separate build mode:

```bash
cmake -S . -B build-fuzz \
  -DENABLE_FUZZING=ON \
  -DCRYPTO_LIBGCRYPT=ON \
  -DKEY_INTERNAL=ON \
  -DMC_INTERNAL=ON \
  -DSA_INTERNAL=ON
cmake --build build-fuzz
```

The compiler/toolchain must provide AFL++ support. See `support/fuzz/CMakeLists.txt` and `support/fuzz/generate_corpus.py` for the current harness and corpus workflow.

## Continuous integration

The GitHub Actions definitions under `.github/workflows/` are the authoritative CI configuration. The current build workflow covers minimal, internal, KMC/DCS, wolfSSL dependency/compatibility, and Rocky Linux configurations. The `build_wolf.sh` script enables both libgcrypt for existing protocol tests and wolfSSL for backend-specific tests, including the ML-KEM proof of concept. CodeQL workflows perform C/C++ analysis, and the formatting workflow checks C and header formatting.

CI triggers and exact environments change over time; consult the workflow files rather than relying on historical branch or operating-system descriptions.

## Validation responsibilities

Before merging a change:

1. Build every configuration affected by the change.
2. Run its complete CTest suite with `--output-on-failure`.
3. Run external KMC/MariaDB tests when those interfaces are affected.
4. Run the documentation build when wiki or public API documentation changes.
5. Inspect sanitizer, static-analysis, and coverage results where enabled.

CryptoLib validates the SDLS-related fields and limits implemented by its configured processing path, but callers remain responsible for supplying a writable buffer of the declared capacity and for enforcing mission-specific requirements outside the library's configured scope.

## Historical test-plan revisions

| Version | Revision date | Reason |
| --- | --- | --- |
| Initial test plan | 2021-11-19 | Initial test plan and procedures |
| 1.0 | 2021-12-02 | Scheduled release |
| 1.0.2 | 2022-01-31 | Scheduled release |
| 1.1.0 | 2022-03-11 | Scheduled release |
| 1.1.1 | 2022-09-20 | Wiki update |
| 1.3.0 | 2023-12-13 | Scheduled release |
| 1.3.1 | 2024-01-10 | Documentation refresh |
| Current wiki | 2026-12-03 | Reconciled with the current source tree and CI configuration |
