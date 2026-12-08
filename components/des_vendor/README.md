# des_vendor

DES and two-key Triple-DES for GlobalPlatform SCP02.

ESP-IDF 6 ships mbedtls 4 / TF-PSA-Crypto, which removed DES. SCP02, which
JCOP3 card managers such as the J3H145 use, still needs it. Kern uses it
only to authenticate to a card manager while it installs the Seedkeeper
applet. No user secret is ever encrypted with DES.

`mbedtls/des.c`, `mbedtls/mbedtls/des.h` and `mbedtls/LICENSE` are copied
unchanged from Mbed TLS `mbedtls-3.6.8`:

| File | SHA-256 |
| --- | --- |
| `library/des.c` | `b3d91e02055fc05f0d28f820e8731445eeeb73a6708bbafc3c988bf631a243b0` |
| `include/mbedtls/des.h` | `05ddc8143ac3c6287946c73556c7a0ee50ecaa74132cf9d7895d9b894a115310` |
| `LICENSE` | `9b405ef4c89342f5eae1dd828882f931747f71001cfba7d114801039b52ad09b` |

Mbed TLS is dual-licensed Apache-2.0 OR GPL-2.0-or-later; Kern uses it under
Apache-2.0. `shim/` holds the few internal mbedtls definitions those files
include, and renames their public symbols to `kern_vendor_*`.

Call it through `crypto_utils` (`crypto_des_*`), not directly.

`test/` runs mbedtls' own DES self-test (the FIPS 46-3 vectors it ships)
and the wrapper against the same vectors: `make -C test run`.
