#include "javacard_cap.h"

#include "deflate_codec.h"

#include <stdlib.h>
#include <string.h>
#include <zlib.h>

enum {
  C_HEADER,
  C_DIRECTORY,
  C_IMPORT,
  C_APPLET,
  C_CLASS,
  C_METHOD,
  C_STATIC_FIELD,
  C_EXPORT,
  C_CONSTANT_POOL,
  C_REF_LOCATION,
  C_COUNT,
};

/* Load order, file name, component tag, required. */
static const struct {
  const char *name;
  uint8_t tag;
  bool required;
} COMPONENTS[C_COUNT] = {
    [C_HEADER] = {"Header.cap", 1, true},
    [C_DIRECTORY] = {"Directory.cap", 2, true},
    [C_IMPORT] = {"Import.cap", 4, true},
    [C_APPLET] = {"Applet.cap", 3, false},
    [C_CLASS] = {"Class.cap", 6, true},
    [C_METHOD] = {"Method.cap", 7, true},
    [C_STATIC_FIELD] = {"StaticField.cap", 8, true},
    [C_EXPORT] = {"Export.cap", 10, false},
    [C_CONSTANT_POOL] = {"ConstantPool.cap", 5, true},
    [C_REF_LOCATION] = {"RefLocation.cap", 9, true},
};

#define EOCD_LEN 22
#define CDH_LEN 46
#define LFH_LEN 30
#define JAVACARD_DIR "javacard/"

static uint16_t u16le(const uint8_t *p) {
  return (uint16_t)(p[0] | (p[1] << 8));
}

static uint32_t u32le(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

const char *jc_cap_result_str(jc_cap_result_t r) {
  switch (r) {
  case JC_CAP_OK:
    return "OK";
  case JC_CAP_ERR_ARG:
    return "Bad argument.";
  case JC_CAP_ERR_ZIP:
    return "Not a CAP file this device can read.";
  case JC_CAP_ERR_CRC:
    return "The CAP file is damaged (CRC).";
  case JC_CAP_ERR_MISSING:
    return "The CAP file lacks a required component.";
  case JC_CAP_ERR_COMPONENT:
    return "The CAP file has a malformed component.";
  case JC_CAP_ERR_TOO_BIG:
    return "The CAP file is too large.";
  case JC_CAP_ERR_MEMORY:
    return "Out of memory.";
  }
  return "Unknown error.";
}

bool jc_aid_equal(const jc_aid_t *a, const uint8_t *aid, size_t len) {
  return a && aid && a->len == len && memcmp(a->aid, aid, len) == 0;
}

void jc_cap_free(jc_cap_t *cap) {
  if (!cap)
    return;
  free(cap->load_file);
  memset(cap, 0, sizeof(*cap));
}

/* Index of the component `name` names, if it sits in a javacard/ directory.
 * `prefix_len` is the length up to and including "javacard/". */
static int component_index(const char *name, size_t len, size_t *prefix_len) {
  const size_t dir = sizeof(JAVACARD_DIR) - 1;
  for (int i = 0; i < C_COUNT; i++) {
    size_t n = strlen(COMPONENTS[i].name);
    if (len < dir + n || memcmp(name + len - n, COMPONENTS[i].name, n) != 0)
      continue;
    size_t p = len - n;
    if (memcmp(name + p - dir, JAVACARD_DIR, dir) != 0)
      continue;
    if (p != dir && name[p - dir - 1] != '/')
      continue;
    *prefix_len = p;
    return i;
  }
  return -1;
}

static jc_cap_result_t read_entry(const uint8_t *zip, size_t zip_len,
                                  const uint8_t *cdh, uint8_t **out,
                                  size_t *out_len) {
  uint16_t flags = u16le(cdh + 8);
  uint16_t method = u16le(cdh + 10);
  uint32_t crc = u32le(cdh + 16);
  uint32_t csize = u32le(cdh + 20);
  uint32_t usize = u32le(cdh + 24);
  uint32_t local = u32le(cdh + 42);
  if (flags & 0x0001)
    return JC_CAP_ERR_ZIP; /* encrypted */
  if (usize > 3 + 0xFFFF)
    return JC_CAP_ERR_COMPONENT;
  if ((size_t)local + LFH_LEN > zip_len || u32le(zip + local) != 0x04034b50)
    return JC_CAP_ERR_ZIP;
  size_t data = (size_t)local + LFH_LEN + u16le(zip + local + 26) +
                u16le(zip + local + 28);
  if (data > zip_len || csize > zip_len - data)
    return JC_CAP_ERR_ZIP;

  uint8_t *buf = NULL;
  size_t n = 0;
  if (method == 0) {
    if (csize != usize)
      return JC_CAP_ERR_ZIP;
    buf = malloc(usize ? usize : 1);
    if (!buf)
      return JC_CAP_ERR_MEMORY;
    memcpy(buf, zip + data, usize);
    n = usize;
  } else if (method == 8) {
    buf = deflate_decompress_raw_alloc(zip + data, csize, &n, 15, usize);
    if (!buf)
      return JC_CAP_ERR_ZIP;
    if (n != usize) {
      free(buf);
      return JC_CAP_ERR_ZIP;
    }
  } else {
    return JC_CAP_ERR_ZIP;
  }
  if (crc32(0L, buf, (uInt)n) != crc) {
    free(buf);
    return JC_CAP_ERR_CRC;
  }
  *out = buf;
  *out_len = n;
  return JC_CAP_OK;
}

static bool component_ok(int which, const uint8_t *c, size_t len) {
  return len >= 3 && c[0] == COMPONENTS[which].tag &&
         (size_t)((c[1] << 8) | c[2]) == len - 3;
}

/* Header: tag, size, DECAFFED, minor, major, flags, then the package's
 * minor, major, AID length and AID. */
static bool parse_header(const uint8_t *c, size_t len, jc_cap_t *out) {
  static const uint8_t magic[4] = {0xDE, 0xCA, 0xFF, 0xED};
  if (len < 13 || memcmp(c + 3, magic, 4) != 0 || c[8] != 2)
    return false;
  uint8_t aid_len = c[12];
  if (aid_len < 5 || aid_len > JC_AID_MAX || 13u + aid_len > len)
    return false;
  out->package_minor = c[10];
  out->package_major = c[11];
  out->package.len = aid_len;
  memcpy(out->package.aid, c + 13, aid_len);
  return true;
}

/* Applet: tag, size, count, then AID length, AID, install method offset. */
static bool parse_applets(const uint8_t *c, size_t len, jc_cap_t *out) {
  if (len < 4)
    return false;
  size_t count = c[3];
  size_t at = 4;
  if (count == 0 || count > JC_APPLETS_MAX)
    return false;
  for (size_t i = 0; i < count; i++) {
    if (at >= len)
      return false;
    uint8_t n = c[at];
    if (n < 5 || n > JC_AID_MAX || at + 1 + n + 2 > len)
      return false;
    out->applets[i].len = n;
    memcpy(out->applets[i].aid, c + at + 1, n);
    at += 1 + n + 2;
  }
  if (at != len)
    return false;
  out->applet_count = count;
  return true;
}

jc_cap_result_t jc_cap_parse(const uint8_t *zip, size_t zip_len,
                             jc_cap_t *out) {
  if (!zip || !out)
    return JC_CAP_ERR_ARG;
  memset(out, 0, sizeof(*out));
  if (zip_len < EOCD_LEN || zip_len > 0x7FFFFFFF)
    return JC_CAP_ERR_ZIP;

  /* The end-of-central-directory record, with up to 64 KiB of comment. */
  size_t eocd = zip_len - EOCD_LEN;
  size_t floor = zip_len > EOCD_LEN + 0xFFFF ? zip_len - EOCD_LEN - 0xFFFF : 0;
  for (;;) {
    if (u32le(zip + eocd) == 0x06054b50 &&
        eocd + EOCD_LEN + u16le(zip + eocd + 20) == zip_len)
      break;
    if (eocd == floor)
      return JC_CAP_ERR_ZIP;
    eocd--;
  }
  uint16_t entries = u16le(zip + eocd + 10);
  uint32_t cd_size = u32le(zip + eocd + 12);
  uint32_t cd_off = u32le(zip + eocd + 16);
  if (u16le(zip + eocd + 4) != 0 || u16le(zip + eocd + 6) != 0 ||
      u16le(zip + eocd + 8) != entries || entries == 0xFFFF ||
      cd_off == 0xFFFFFFFF || (size_t)cd_off + cd_size > eocd)
    return JC_CAP_ERR_ZIP;

  uint8_t *parts[C_COUNT] = {0};
  size_t sizes[C_COUNT] = {0};
  size_t prefix = 0;
  const char *prefix_name = NULL;
  jc_cap_result_t r = JC_CAP_OK;
  size_t at = cd_off;

  for (uint16_t e = 0; e < entries; e++) {
    if (at + CDH_LEN > (size_t)cd_off + cd_size ||
        u32le(zip + at) != 0x02014b50) {
      r = JC_CAP_ERR_ZIP;
      goto out;
    }
    size_t name_len = u16le(zip + at + 28);
    size_t next =
        at + CDH_LEN + name_len + u16le(zip + at + 30) + u16le(zip + at + 32);
    if (next > (size_t)cd_off + cd_size) {
      r = JC_CAP_ERR_ZIP;
      goto out;
    }
    const char *name = (const char *)zip + at + CDH_LEN;
    size_t p = 0;
    int which = component_index(name, name_len, &p);
    if (which >= 0) {
      /* Every component sits in the same package directory, once. */
      if (prefix_name &&
          (p != prefix || memcmp(name, prefix_name, prefix) != 0)) {
        r = JC_CAP_ERR_ZIP;
        goto out;
      }
      prefix = p;
      prefix_name = name;
      if (parts[which]) {
        r = JC_CAP_ERR_ZIP;
        goto out;
      }
      r = read_entry(zip, zip_len, zip + at, &parts[which], &sizes[which]);
      if (r != JC_CAP_OK)
        goto out;
      if (!component_ok(which, parts[which], sizes[which])) {
        r = JC_CAP_ERR_COMPONENT;
        goto out;
      }
    }
    at = next;
  }

  size_t code = 0;
  for (int i = 0; i < C_COUNT; i++) {
    if (!parts[i] && COMPONENTS[i].required) {
      r = JC_CAP_ERR_MISSING;
      goto out;
    }
    code += sizes[i];
  }
  if (!parse_header(parts[C_HEADER], sizes[C_HEADER], out) ||
      (parts[C_APPLET] &&
       !parse_applets(parts[C_APPLET], sizes[C_APPLET], out))) {
    r = JC_CAP_ERR_COMPONENT;
    goto out;
  }
  if (code + 4 > JC_LOAD_FILE_MAX) {
    r = JC_CAP_ERR_TOO_BIG;
    goto out;
  }

  size_t head = code < 0x80 ? 2 : code <= 0xFF ? 3 : 4;
  out->load_file = malloc(head + code);
  if (!out->load_file) {
    r = JC_CAP_ERR_MEMORY;
    goto out;
  }
  uint8_t *lf = out->load_file;
  lf[0] = 0xC4;
  if (head == 2) {
    lf[1] = (uint8_t)code;
  } else if (head == 3) {
    lf[1] = 0x81;
    lf[2] = (uint8_t)code;
  } else {
    lf[1] = 0x82;
    lf[2] = (uint8_t)(code >> 8);
    lf[3] = (uint8_t)code;
  }
  size_t w = head;
  for (int i = 0; i < C_COUNT; i++) {
    if (!parts[i])
      continue;
    memcpy(lf + w, parts[i], sizes[i]);
    w += sizes[i];
  }
  out->load_file_len = w;
  out->code_len = code;

out:
  for (int i = 0; i < C_COUNT; i++)
    free(parts[i]);
  if (r != JC_CAP_OK)
    jc_cap_free(out);
  return r;
}
