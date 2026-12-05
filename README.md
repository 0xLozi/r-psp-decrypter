# r-psp-decrypter
Pure Rust PSP `~PSP` / `EBOOT.BIN` PRX decrypter. It emulates KIRK cryptographic operations that are needed to turn an encrypted module into standard 32-bit MIPS ELF, without the needs of any PSP hardware or C/C++ FFI.

![Rust](https://img.shields.io/badge/Rust-000000?style=for-the-badge&logo=rust&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-blue.svg)


## What exactly does
* Detects ~PSP container and parses the encrypted PRX header
* Resolves PRX tag against key tables
* Expands seed and decrypts the KIRK Header.
* Performs KIRK AES-128-CBC payload decryption.
* Writes the decrypted payload as an ELF file.

The project uses the RustCrypto crates such as aes, cbc, cmac and sha1. The verified PRX path uses AES-128-CBC and SHA-1; CMAC is also implemented for the KIRK CMD10 routine. But there's no bindgen, cc, or C/C++ library in the current path.

## What it does not do
* No PBP, PSAR, or firmware update decryption.
* No ECDSA signature verification

This readme.md is incomplete. Later on I'll update it when I finish type6






