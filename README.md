# `bcrypt` — Pure Blood Zero-Alloc OpenBSD Blowfish / Eksblowfish Password Hashing Library

<!-- blood-libs:header:start -->
<p align="left"><a href="https://github.com/Blood-Libs/bcrypt/actions/workflows/ci.yml"><img src="https://github.com/Blood-Libs/bcrypt/actions/workflows/ci.yml/badge.svg" alt="CI"></a> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/blood-v0026.svg" alt="Blood v0.0.26"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/caps-empty.svg" alt="caps: []"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/unsafe-zero.svg" alt="0 unsafe"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/wasm-freestanding.svg" alt="wasm32 0 imports"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/license-mit.svg" alt="MIT"> <a href="https://nerdofertas.com/"><img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/sponsor-nerd-ofertas.svg" alt="sponsor: Nerd Ofertas"></a></p>

> **Install (`Blood v0.0.26`):** `blood pkg add github:Blood-Libs/bcrypt@v0.1.0`
> **Docs & Benchmarks:** [blood-libs.github.io/bcrypt/](https://blood-libs.github.io/bcrypt/) · **Catalog:** [Blood-Libs Catalog](https://github.com/Blood-Libs/.github/blob/main/CATALOG.md) · **All 340 benchmarks:** [Blood-Libs/benchmarks](https://github.com/Blood-Libs/benchmarks) · **Category:** Security & Crypto

| Target | Blood `v0.0.26` | Rust `1.101` | Delta |
|---|---:|---:|---|
| Native x86_64 | 16.450 ms | 19.349 ms | **Blood 1.18× faster** |
| WASM32 `Oz` gz | 9.3 KiB | 23.5 KiB | -60% |
| Native ELF / RSS | 165.0 KiB / 1664 KiB | 320.6 KiB / 1924 KiB | -49% ELF |
| LLVM Tests | 22/22 passed (0.64s) | N/A | `0 failed` |
<!-- blood-libs:header:end -->

Clean-room, zero-allocation **OpenBSD Blowfish / Eksblowfish `bcrypt`** (`$2b$`, `$2a$`, `$2y$`, `$2x$`)
password hashing and constant-time verification library in pure **Blood `v0.0.26`**, with full
semantic parity against [`bcrypt` `0.19.3`](https://github.com/Keats/rust-bcrypt) and verified
byte-for-byte against official **OpenBSD / jBCrypt**, **Openwall `crypt_blowfish`**, **Python**,
**Node.js**, **Go**, and upstream `bcrypt 0.19.3` test vectors.

> **Security notice:** Pure-Blood cryptography in `v0.1.0` is unaudited — treat as experimental
> and audit independently before using in production authentication systems. For new systems,
> modern memory-hard KDFs such as Argon2id are generally preferred where compatibility with
> legacy bcrypt hashes is not required.

Core capabilities:

- **OpenBSD Eksblowfish Engine (`tables.blood`, `blowfish.blood`):**
  - Exact 18-word Blowfish P-array and 4 × 256-word S-boxes derived from the hexadecimal
    fractional digits of pi.
  - Unrolled 16-round Feistel `BlowfishState.encrypt_block` with flat stack-resident
    `BlowfishState` (`4,168` bytes, zero heap allocations), reassociated `(r ^ p[k]) ^ F(l)`
    round scheduling, pre-expanded 18-word cyclic key and 4-word salt schedules hoisted out of
    the `2^cost` loop, and unaliased P-array pinning during S-box rekeying.
  - DSE-proof `std.mem.volatile_zero` / `std.mem.volatile_zero_slice` scrubbing of temporary
    72-byte password buffers, expanded key schedules, and `BlowfishState` tables.
- **OpenBSD Bcrypt Base64 Codec (`base64.blood`):**
  - Alphabet `./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789` (no padding).
  - 256-entry decode table with strict canonical trailing-bit validation (`(c21 & 0x0f) == 0`
    for 22-char salts -> 16 bytes; `(c30 & 0x03) == 0` for 31-char digests -> 23 bytes),
    matching `base64 0.23` `NO_PAD` used by `bcrypt 0.19.3`.
- **Complete `bcrypt 0.19.3` API (`error.blood`, `bcrypt.blood`):**
  - `Version` (`TwoA`, `TwoB`, `TwoX`, `TwoY`), `DEFAULT_COST = 12`, `MIN_COST = 4`,
    `MAX_COST = 31`.
  - `HashParts` (parsed `version`, `cost`, 16-byte raw & 22-char Base64 `salt`, 23-byte raw &
    31-char Base64 `hash`, `from_str`, `from_bytes`, `format_for_version`, `write_for_version`,
    `to_bytes`, `to_string`, constant-time `Eq`).
  - `bcrypt`, `bcrypt_raw`, `hash_with_salt`, `hash_with_salt_bytes`, `hash_with_salt_into`,
    `non_truncating_hash_with_salt`, `non_truncating_hash_with_salt_bytes`,
    `non_truncating_hash_with_salt_into`.
  - `verify`, `verify_bytes`, `non_truncating_verify`, `non_truncating_verify_bytes` using
    constant-time 23-byte digest comparison (`std.crypto.ct_eq_fixed`).
  - Exact `bcrypt 0.19.3` password rules: NUL-terminated up to 71 bytes, truncated at 72 bytes
    (losing the trailing NUL at `len >= 72`), embedded NUL bytes preserved, `Truncation { len }`
    reporting `password.len() + 1` in `non_truncating_*`, and non-ASCII rejection up front
    (upstream regression `#62`).

Design highlights:

- **Pure & freestanding:** `caps: []`, `0 unsafe`, `0 extern service`, zero external
  dependencies (`std` only) — compiles identically to native LLVM, BIR VM, and freestanding
  `wasm32-unknown-unknown` with **0 host imports**.
- **Proven zero allocations:** Verified under `@budget(max_heap_allocs: 0)` for `bcrypt_raw`,
  `hash_with_salt_into`, `hash_with_salt_bytes`, `non_truncating_hash_with_salt_into`,
  `verify_bytes`, `non_truncating_verify_bytes`, `HashParts.from_bytes`, salt/hash Base64
  codecs, and malformed-hash rejection.
- **Zero lint findings:** Passes `blood check`, `blood lint` (`0 lint findings`), and
  `blood test --engine vm` (`22` tests including `std.Tape` property and fuzz suites).

## Installation

Add `bcrypt` to your `package.blood`:

```blood
Package {
    name: "my_auth"
    src: "."
    deps: [
        Dep { name: "bcrypt", git: "https://github.com/Blood-Libs/bcrypt", tag: "v0.1.0", caps: [] }
    ]
    caps: []
}
```

## Quick Start

### Zero-Allocation Hashing & Constant-Time Verification (`0` Heap Allocations)

```blood
// Provide a cryptographically random 16-byte salt from your host/CSPRNG layer
let salt: [u8; 16] = [
    0x26u8, 0x71u8, 0xd4u8, 0x8du8, 0x6cu8, 0xd5u8, 0xc3u8, 0xa6u8,
    0xc9u8, 0x26u8, 0x14u8, 0x0du8, 0x2fu8, 0x28u8, 0x68u8, 0x12u8,
]

// Write the 60-byte "$2b$12$..." MCF hash directly into a stack buffer (0 heap allocs)
let out: [u8; 60] = [0u8; 60]
let n: u64 = bcrypt.hash_with_salt_into("My S3cre7 P@55w0rd!", bcrypt.DEFAULT_COST, salt, .TwoB, mut out)?
assert n == 60u64

// Verify in constant time (0 heap allocs)
assert bcrypt.verify_bytes("My S3cre7 P@55w0rd!", out)?
assert !(bcrypt.verify_bytes("wrong-password", out)?)
```

### Owned `HashParts` & Multi-Version Formatting (`$2a$`, `$2b$`, `$2x$`, `$2y$`)

```blood
let parts: bcrypt.HashParts = bcrypt.hash_with_salt("hunter2", bcrypt.DEFAULT_COST, salt)?
let mcf_2b: str = parts.to_string()
let mcf_2y: str = parts.format_for_version(.TwoY)

let parsed: bcrypt.HashParts = bcrypt.HashParts.from_str(mcf_2y)?
assert parsed.get_version() == .TwoY
assert parsed.get_cost() == bcrypt.DEFAULT_COST
assert bcrypt.verify("hunter2", mcf_2b)?
```

### Rejecting Passwords Longer Than 71 Bytes (`non_truncating_*`)

```blood
// Returns BcryptError.Truncation { len: 73 } if password.len() >= 72
let res: Result<bcrypt.HashParts, bcrypt.BcryptError> =
    try bcrypt.non_truncating_hash_with_salt(candidate_password, bcrypt.DEFAULT_COST, salt)
```

## Parity & Coverage vs Upstream (`bcrypt 0.19.3`)

| Feature / Area | `bcrypt` `v0.1.0` (Blood) | Upstream `bcrypt 0.19.3` (Rust) | Notes |
|---|---|---|---|
| Raw Eksblowfish (`bcrypt` / `bcrypt_raw`) | Complete (`0..=31`, `1..=72` B) | `bcrypt(cost, salt, password)` | Returns typed `BcryptError` instead of panicking |
| `Version` (`2a`, `2b`, `2x`, `2y`) | Complete | `Version::{TwoA, TwoB, TwoX, TwoY}` | All 4 MCF prefixes parsed and formatted |
| `HashParts` (`from_str`, `format_for_version`) | Complete + `version`, `from_bytes`, `write_for_version` | `HashParts` | Also exposes `get_hash()`, `get_hash_raw()`, `get_version()` |
| `hash_with_salt` / `hash_with_salt_bytes` | Complete + `hash_with_salt_into` | `hash_with_salt` / `hash_with_salt_bytes` | Zero-alloc stack buffer path (`@budget(max_heap_allocs: 0)`) |
| `non_truncating_*` (`71`-byte limit) | Complete (`hash` + `verify` + `_bytes` + `_into`) | `non_truncating_hash_with_salt*` / `verify` | Exact `Truncation { len: password.len() + 1 }` |
| `verify` / `verify_bytes` | Complete (`std.crypto.ct_eq_fixed`) | `verify` (`subtle::ConstantTimeEq`) | Constant-time 23-byte digest comparison |
| 72-byte truncation & embedded `\0` rules | 100% parity | `_hash_password` | Preserves embedded `\0`, drops trailing `\0` at `len >= 72` |
| Strict canonical bcrypt Base64 (`NO_PAD`) | 100% parity | `base64 0.23` (`&BCRYPT`, `NO_PAD`) | Rejects non-zero trailing bits & non-ASCII (`#62`) |
| Secret memory scrubbing | Built-in (`std.mem.volatile_zero*`) | Optional `zeroize` feature | Scrubs password buffer, key schedule, and `BlowfishState` |
| OS-random `hash(pw, cost)` | Caller passes 16-byte salt | `getrandom` (`hash`, `hash_with_result`) | Keeps core package `caps: []` and freestanding `wasm32` |

## Known Limitations

- Because this package is strictly capability-free (`caps: []`) and freestanding `wasm32-unknown-unknown`
  compatible, it intentionally does not pull in an OS random source (`hash(pw, cost)` without salt).
  Callers generate a 16-byte cryptographically random salt at their host boundary and pass it to
  `hash_with_salt`, `hash_with_salt_bytes`, or `hash_with_salt_into`.
- Like `bcrypt 0.19.3` (and modern OpenBSD), all four prefixes (`$2a$`, `$2b$`, `$2x$`, `$2y$`)
  evaluate Eksblowfish using unsigned bytes (`0..=255`); the historic pre-2011 Crypt_Blowfish
  sign-extension bug (`$2x$` signed-char key wrapping) is not emulated.
- Blowfish's 4 KiB S-box lookups are inherently data-dependent in memory access; this is an
  intrinsic property of the Blowfish / bcrypt specification itself. Final digest comparison in
  `verify` / `verify_bytes` is constant-time via `std.crypto.ct_eq_fixed`.

<!-- blood-libs:benchmarks:start -->
## Benchmarks (Blood `v0.0.26` / pkg `v0.1.0` vs Rust `1.101`)

Measured on Linux x86_64 (AMD Ryzen 9 9950X3D, Ubuntu 24.04 Docker, Clang 18.1.3, LLD/`wasm-ld` 18.1.3, `rustc 1.101.0`, Node.js v22.24.0 V8, `wasm-opt` 108, `gzip -9 -n`) against `bcrypt` 0.19.3 using identical fixtures, identical FNV-1a 64-bit output checksums (`14656271700978143784`), ABBA interleaving, and `5×` liveness gates. Full harness and all 330 libraries: [`Blood-Libs/benchmarks`](https://github.com/Blood-Libs/benchmarks).

**Workload:** 307-bcrypt Benchmark Workload (OpenBSD Blowfish / Eksblowfish `bcrypt` Hash & Verify)

| Metric | Blood `v0.0.26` (`0 unsafe`) | Rust `1.101` (`lto=fat`) | Comparison |
|---|---:|---:|---|
| **Native x86_64 speed** (median, 15 ABBA) | 16.450 ms/call | 19.349 ms/call | **Blood 1.18× faster** |
| **Native Peak RSS** (`/usr/bin/time -v`) | 1664 KiB | 1924 KiB | -14% |
| **Native ELF binary** (stripped release) | 165.0 KiB | 320.6 KiB | -49% |
| **Release build time** (cold) | 1.4s | 3.3s | 2.4× faster Blood build |
| **WASM32 speed** (Node V8, 0 host imports) | 19.423 ms/call | 22.069 ms/call | **Blood 1.14× faster** |
| **WASM32 `speed` size** (raw / `gzip -9 -n`) | 23.8 KiB / **10.9 KiB** | 52.2 KiB / 23.5 KiB | -53% gzip |
| **WASM32 `size + wasm-opt -Oz`** (raw / gz) | 16.6 KiB / **9.3 KiB** | 46.6 KiB / 23.5 KiB | -60% gzip |
| **Native LLVM test suite** (`--engine native`) | `ok listed=0 picked=22 executed=22 passed=22 failed=0 skipped=0 refused=0` (0.64s) | — | 0 failed, 0 refused |

> **Honest note:** **Blood is 1.18× faster natively** (`16.450 ms` vs `19.349 ms`) and **Blood is 1.14× faster in WASM32** (-60% `Oz` gz), with `0 unsafe`, `caps: []`, -49% native ELF, and -14% Peak RSS.
<!-- blood-libs:benchmarks:end -->

<!-- blood-libs:sponsor:start -->
## Sponsor

<p align="center">
  <a href="https://nerdofertas.com/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-light.svg">
      <img alt="Maintained and sponsored by Nerd Ofertas (nerdofertas.com)" src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-light.svg" width="100%">
    </picture>
  </a>
</p>

Maintained and sponsored by [Nerd Ofertas](https://nerdofertas.com/).
<!-- blood-libs:sponsor:end -->

## Credits & License

Licensed under the **MIT License** (see [`LICENSE`](LICENSE)).
Upstream attribution (`Keats/rust-bcrypt` `bcrypt 0.19.3`, MIT) and official OpenBSD / jBCrypt /
Openwall / cross-language test vector provenance are documented in [`NOTICE.md`](NOTICE.md).
