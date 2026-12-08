/*
 * Java Card CAP file (a ZIP archive) to GlobalPlatform load file.
 *
 * The components under <package>/javacard/ are concatenated in the order
 * GlobalPlatformPro uses (Header, Directory, Import, Applet, Class, Method,
 * StaticField, Export, ConstantPool, RefLocation; Descriptor and Debug are
 * left out) and wrapped in a C4 TLV. Each entry's CRC-32 and each
 * component's tag and size are checked. Stored and deflated entries are
 * read; ZIP64, encryption and split archives are refused.
 */

#ifndef JAVACARD_CAP_H
#define JAVACARD_CAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define JC_AID_MAX 16
#define JC_APPLETS_MAX 4
/* A component's size is a u2, so none can exceed 3 + 65535 bytes. The
 * whole load file is capped well under the 256 LOAD blocks P2 can count. */
#define JC_LOAD_FILE_MAX (60 * 1024)

typedef enum {
  JC_CAP_OK = 0,
  JC_CAP_ERR_ARG,
  JC_CAP_ERR_ZIP,       /* not a ZIP, or one this reader does not handle */
  JC_CAP_ERR_CRC,       /* an entry does not match its CRC-32 */
  JC_CAP_ERR_MISSING,   /* a required component is absent */
  JC_CAP_ERR_COMPONENT, /* a component's tag or size is wrong */
  JC_CAP_ERR_TOO_BIG,
  JC_CAP_ERR_MEMORY,
} jc_cap_result_t;

typedef struct {
  uint8_t aid[JC_AID_MAX];
  uint8_t len;
} jc_aid_t;

typedef struct {
  uint8_t *load_file; /* C4 || BER length || code, heap */
  size_t load_file_len;
  size_t code_len;
  jc_aid_t package;
  uint8_t package_major;
  uint8_t package_minor;
  jc_aid_t applets[JC_APPLETS_MAX];
  size_t applet_count;
} jc_cap_t;

jc_cap_result_t jc_cap_parse(const uint8_t *zip, size_t zip_len, jc_cap_t *out);
void jc_cap_free(jc_cap_t *cap);

const char *jc_cap_result_str(jc_cap_result_t r);

bool jc_aid_equal(const jc_aid_t *a, const uint8_t *aid, size_t len);

#endif
