# mbedtls/ is the DES code of mbedtls 3.6.8, unmodified. shim/ stands in for
# the few mbedtls internals it includes. Nothing here depends on the real
# mbedtls component, so its headers never meet these shims.
idf_component_register(
    SRCS
        "src/kern_des.c"
        "mbedtls/des.c"
    INCLUDE_DIRS
        "include"
    PRIV_INCLUDE_DIRS
        "shim"
        "mbedtls"
)
