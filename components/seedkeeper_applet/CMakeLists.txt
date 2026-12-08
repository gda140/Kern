# The Seedkeeper applet, built into the P4-Pico firmware so a blank
# JavaCard can be set up without a computer. The .cap is upstream's release
# file, unchanged; the build stops if its hash drifts.
set(SEEDKEEPER_CAP "${CMAKE_CURRENT_LIST_DIR}/SeedKeeper-v0.2-0.1.cap")
set(SEEDKEEPER_CAP_SHA256
    "28dbae3c7c130a6f7d0e6d05f41386ffd93976fd290eaa5d8db708b9903dabcd")
file(SHA256 "${SEEDKEEPER_CAP}" _seedkeeper_cap_sha256)
if(NOT _seedkeeper_cap_sha256 STREQUAL SEEDKEEPER_CAP_SHA256)
  message(FATAL_ERROR "SeedKeeper-v0.2-0.1.cap: SHA-256 ${_seedkeeper_cap_sha256}, "
                      "expected ${SEEDKEEPER_CAP_SHA256}")
endif()

idf_component_register(
    SRCS "seedkeeper_applet.c"
    INCLUDE_DIRS "include"
    EMBED_FILES "SeedKeeper-v0.2-0.1.cap"
)
