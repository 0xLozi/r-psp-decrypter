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




## Overview
`r-psp-decrypter` unpacks, decrypts, and decompress encrypted PSP game executables (`~PSP` PRX / `EBOOT.BIN` files) into standard `\x7FELF` binaries without needing on original PSP hardware or using C/C++ FFI bindings whatsoever.

**Note:** This tool was made by doing reverse-engineering the original C/C++ implementation tool. Also, this is not a PSP homebrew app. It's scope is for PSP game PRX executables (`~PSP`); If you want an implementation for firmware/PSAR archives, those were move to /deprecated since I'm not so sure if the original implementation for it was made correctly. I opened an issue about it inside the original repo. However I got no response yet...

### Key Features
* **Pure Rust Cryptography & Decompression:** It replaces legacy C/C++ FFI (`bindgen` / `cc`) with native Rust crates (`aes`, `cbc`, `cmac`, `sha1`, `flate2`).
* **KIRK Engine Software Emulation:** Implements `kirk_cmd1`, `kirk_cmd4`, `kirk_cmd7`, and `kirk_cmd10` with AES-128-CBC decryption, CMAC-AES-128 header/payload integrity checks, and internal key-vault resolution.
* **PRX Format Support:** Parses and decrypts `~PSP` headers across PRX Types `0`, `1`, `2`, and `5`, including XOR unscrambling, KIRK payload decryption, and gzip decompression (However this last one was for PSAR files... But it took me so much time to reverse-engineering it that I just moved that file into `/deprecrated`).
* **Panic Resistant Error Handling:** It enforces minimum header bounds (`0x150` bytes) and propagates typed `KirkError` and `PspError` variants (`thiserror`) via `?` across the active crate with zero `.unwrap()` calls whatsoever.
* **Fuzz-Tested Stability:** I verified the tool against truncated headers by using `libFuzzer` (`cargo-fuzz`) with persisted regression tests.


## Building and Usage
### Build from Source
```bash
git clone https://github.com/0xLozi/r-psp-decrypter.git
cd r-psp-decrypter
cargo build --release
```






