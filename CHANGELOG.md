# Changelog

All notable changes to `bcrypt` (`Blood-Libs/bcrypt`) will be documented in this file.

## [0.1.0] - 2026-12-31

### Added
- **Constants, Versions & Error Taxonomy (`error.blood`):**
  - Specification constants (`MIN_COST = 4`, `MAX_COST = 31`, `DEFAULT_COST = 12`,
    `MAX_PASSWORD_LEN = 72`, `SALT_SIZE = 16`, `SALT_BASE64_LEN = 22`, `HASH_SIZE = 23`,
    `HASH_BASE64_LEN = 31`, `RAW_OUTPUT_SIZE = 24`, `MCF_HASH_LEN = 60`).
  - `Version` enum (`TwoA`, `TwoB`, `TwoX`, `TwoY`) with `as_str`, `as_bytes`, `from_bytes`,
    and `std.Show`.
  - Zero-allocation `@derive(Copy, Eq, Hash, Show)` `BcryptError` (`CostNotAllowed`,
    `InvalidHash { kind: InvalidHashKind }`, `Truncation`, `InvalidPasswordLength`,
    `BufferTooSmall`).
- **OpenBSD Eksblowfish Engine (`tables.blood`, `blowfish.blood`):**
  - Exact 18-word P-array (`P_INIT`) and 4 × 256-word S-boxes (`S0_INIT..S3_INIT`) from the
    hexadecimal fractional digits of pi.
  - Stack-resident `BlowfishState` (`init_state`, `eks_expand_key`, `expand_key`, unrolled
    16-round Feistel `encrypt_block`, `volatile_zero`), hoisted cyclic key/salt schedules,
    unaliased P-array pinning during S-box rekeying, and `bcrypt_raw` / `bcrypt`.
- **OpenBSD Bcrypt Base64 Codec (`base64.blood`):**
  - Zero-allocation `base64_encode_into`, `base64_decode_into`, `encode_salt_into`,
    `decode_salt_bytes`, `encode_hash_into`, `decode_hash_bytes`, plus owning `base64_encode`,
    `base64_decode`, `encode_salt`, and `encode_hash` with strict canonical trailing-bit checks.
- **High-Level `bcrypt 0.19.3` Parity API (`bcrypt.blood`):**
  - `HashParts` (`from_str`, `from_bytes`, `format_for_version`, `write_for_version`,
    `to_bytes_for_version`, `to_bytes`, `to_string`, getters, constant-time `std.Eq`, `std.Show`).
  - `hash_with_salt`, `hash_with_salt_bytes`, `hash_with_salt_into`,
    `non_truncating_hash_with_salt`, `non_truncating_hash_with_salt_bytes`,
    `non_truncating_hash_with_salt_into`, `verify`, `verify_bytes`, `non_truncating_verify`,
    `non_truncating_verify_bytes`, `split_hash`, and `split_hash_bytes`.
- **Verification Suite (`bcrypt_tests.blood`, `budget_property_tests.blood`):**
  - 22 BIR VM tests covering OpenBSD / jBCrypt / Openwall / Python / Node / Go / upstream
    `bcrypt 0.19.3` test vectors, UTF-8 `"ππππππππ"`, 72-byte truncation & `non_truncating_*`,
    embedded NUL-byte distinctness + all-NUL quirk, malformed MCF & `#62` multi-byte UTF-8
    rejection, `@budget(max_heap_allocs: 0)` proofs, `std.Tape` property tests, and zero-trap
    fuzzing on arbitrary bytes.
