# NOTICE

`bcrypt` (`Blood-Libs/bcrypt`) is an independent, clean-room pure Blood implementation of
OpenBSD Blowfish / Eksblowfish `bcrypt` password hashing and verification (`$2a$`, `$2b$`,
`$2x$`, `$2y$`), providing exact pi-derived P-array and S-boxes, unrolled 16-round Feistel
Eksblowfish key setup, strict canonical OpenBSD bcrypt Base64 encoding/decoding, `HashParts`
MCF parsing/formatting, `non_truncating_*` 72-byte enforcement, and constant-time digest
verification.

## Upstream Reference Studied

- **Project:** `Keats/rust-bcrypt` — crate `bcrypt` `0.19.3`
  - **Repository:** <https://github.com/Keats/rust-bcrypt>
  - **Crates.io `bcrypt 0.19.3` VCS SHA (`.cargo_vcs_info.json`):** `d8c4bb38823d8c79198323f69e7283255a1dbcbc`
  - **Original Author / Copyright:** Vincent Prouillet `<hello@prouilletvincent.com>` / Copyright (c) 2020 Vincent Prouillet
  - **Original License:** `MIT`

## Specifications & Official Test Vectors Verified

- **OpenBSD Eksblowfish / `bcrypt` Specification:**
  - Niels Provos & David Mazieres, *"A Future-Adaptable Password Scheme"*, USENIX 1999.
  - Bruce Schneier, *"Description of a New Variable-Length Key, 64-Bit Block Cipher (Blowfish)"*, FSE 1993 (initial P-array and 4 S-boxes derived from the hexadecimal fractional digits of pi).
- **OpenBSD / jBCrypt Official Test Vectors:**
  - Empty password `""`, `"a"`, `"abc"`, `"abcdefghijklmnopqrstuvwxyz"`, and
    `"~!@#$%^&*()      ~!@#$%^&*()PNBFRD"` (`$2a$06$...`), plus raw 23-byte Eksblowfish
    vectors from `jBCrypt` (`TestBCrypt.java`).
- **Openwall `crypt_blowfish` Test Vectors:**
  - `"U*U"`, `"U*U*"`, `"U*U*U"`, `""`, unsigned high-bit binary passwords (`\xff\xff\xa3`,
    `\xa3` across `$2a$`/`$2y$`), and the exact 72-byte & `>72`-byte truncation vector.
- **Cross-Language & Upstream `bcrypt 0.19.3` Test Vectors:**
  - Python (`pyca/bcrypt`), Node.js (`bcrypt`), Go (`golang.org/x/crypto/bcrypt`, including
    32-byte binary input with embedded `0x00` and UTF-8 `"ππππππππ"`), fixed-salt `$2b$05$`,
    100-byte truncation, `non_truncating_*` (`71`-byte pass / `72`-byte `Truncation(73)`),
    embedded NUL-byte distinctness matrix + all-NUL cyclic quirk, and regression `#62`
    multi-byte UTF-8 non-ASCII rejection.

## Upstream Compatibility Notes (`bcrypt 0.19.3`)

- `bcrypt` in Blood is pure (`caps: []`, `0 unsafe`, `0` external dependencies) and does not
  require an OS randomness capability: callers pass an explicit 16-byte salt (`hash_with_salt`,
  `hash_with_salt_bytes`, `hash_with_salt_into`, `non_truncating_hash_with_salt*`).
- OpenBSD bcrypt Base64 decoding enforces strict canonical trailing zero bits
  (`(last & 0x0f) == 0` for 22-char salts, `(last & 0x03) == 0` for 31-char digests), matching
  `base64 0.23` `GeneralPurpose::new(&BCRYPT, NO_PAD)` used by `bcrypt 0.19.3`.
- Hot paths (`bcrypt_raw`, `hash_with_salt_into`, `hash_with_salt_bytes`, `verify_bytes`,
  `HashParts.from_bytes`, Base64 salt/hash codecs, and malformed-hash rejection) are proven
  allocation-free under `@budget(max_heap_allocs: 0)`.

This repository contains no Rust source code copied verbatim from any upstream crate; all
Blood source files are original implementations written in Blood `v0.0.26` and licensed under
the MIT License (see `LICENSE`).
