# CryptoLib

![CryptoLib logo](https://github.com/user-attachments/assets/acb15175-9ba5-44a5-ae86-c9615400fcb7)

CryptoLib is a C implementation of the CCSDS Space Data Link Security (SDLS) protocol. It applies and processes security for these transfer-frame families:

- Telecommand (TC)
- Telemetry (TM)
- Advanced Orbiting Systems (AOS)

The library can provide clear, authentication-only, encryption-only, and authenticated-encryption services according to the selected Security Association (SA). SDLS Extended Procedures are available as an optional, experimental build feature.

## Architecture

CryptoLib separates protocol processing from its replaceable services:

| Service | Implementations represented in the current source tree |
| --- | --- |
| Cryptography | libgcrypt, wolfSSL, KMC Crypto Service, custom module |
| Key management | in-memory, file-backed symmetric keys, KMC, custom module |
| Security Association database | in-memory, MariaDB, custom module |
| Monitoring and control | internal, disabled, custom module |

The public configuration API selects one implementation of each service at runtime. The corresponding implementation must also be enabled when CryptoLib is compiled.

The current cipher-suite identifiers include AES-256-GCM, AES-256-CBC, AES-256-CBC-MAC, AES-256-CCM, and AES-256-GCM-SIV. Authentication identifiers include AES-256-CMAC, HMAC-SHA-256, and HMAC-SHA-512. Availability can vary by cryptography backend.

## Documentation

- [Environment and building](Environment_Building.md)
- [Using the library](Usage.md)
- [Testing and validation](Testing_Validation.md)
- [Releases](Releases.md)

The C declarations in `include/crypto.h`, configuration types in `include/crypto_config_structs.h`, and error values in `include/crypto_error.h` are the authoritative API references.

## Standards references

### Blue Books

- [CCSDS 355.0-B-1: Space Data Link Security Protocol](https://public.ccsds.org/Pubs/355x0b1.pdf)
- [CCSDS 355.1-B-1: SDLS Extended Procedures](https://public.ccsds.org/Pubs/355x1b1.pdf)
- [CCSDS 352.0-B-2: CCSDS Cryptographic Algorithms](https://public.ccsds.org/Pubs/352x0b2.pdf)

### Green Book

- [CCSDS 350.0-G-3: The Application of Security to CCSDS Protocols](https://public.ccsds.org/Pubs/350x0g3.pdf)
