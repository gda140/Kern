/*
 * GlobalPlatform SCP02/SCP03, the CAP reader, and the install sequence
 * against a scripted card. Expected bytes come from fixtures/gp, an
 * independent Python model of GlobalPlatformPro.
 *
 * ./test_gp [file.cap sha256-of-code] also checks a real CAP file.
 */

#include "../crypto_utils.h"
#include "../gp.h"
#include "../gp_install.h"
#include "../javacard_cap.h"
#include "fixtures/gp/gp_vectors.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int tests_run = 0;
static int tests_failed = 0;

static void check(const char *name, bool ok) {
  tests_run++;
  if (!ok)
    tests_failed++;
  printf("Testing: %s... %s\n", name, ok ? "PASS" : "FAIL");
}

static const uint8_t SK_APPLET[] = {0x53, 0x65, 0x65, 0x64, 0x4B, 0x65,
                                    0x65, 0x70, 0x65, 0x72, 0x00};

static gp_keys_t default_keys(void) {
  gp_keys_t k;
  memcpy(k.enc, GP_DEFAULT_KEY, GP_KEY_LEN);
  memcpy(k.mac, GP_DEFAULT_KEY, GP_KEY_LEN);
  return k;
}

static void test_session(const char *tag, const uint8_t *host,
                         const uint8_t *resp, size_t resp_len,
                         const uint8_t *ext, size_t ext_len,
                         const uint8_t *install, size_t install_len,
                         const uint8_t *load, size_t load_len) {
  char name[80];
  gp_keys_t keys = default_keys();
  gp_session_t s;
  uint8_t out[GP_WRAPPED_MAX];
  size_t n = 0;

  gp_result_t r =
      gp_session_open(&s, &keys, host, resp, resp_len, out, sizeof(out), &n);
  snprintf(name, sizeof(name), "%s external authenticate", tag);
  check(name, r == GP_OK && n == ext_len && memcmp(out, ext, n) == 0);

  /* The two commands after it, unwrapped from the reference. */
  uint8_t cmd[5 + 64];
  memcpy(cmd, "\x80\xE6\x02\x00", 4);
  cmd[4] = (uint8_t)(install_len - 5 - 8);
  memcpy(cmd + 5, install + 5, cmd[4]);
  n = gp_wrap(&s, cmd, 5u + cmd[4], out, sizeof(out));
  snprintf(name, sizeof(name), "%s C-MAC, second command", tag);
  check(name, n == install_len && memcmp(out, install, n) == 0);

  memcpy(cmd, "\x80\xE8\x80\x00", 4);
  cmd[4] = (uint8_t)(load_len - 5 - 8);
  memcpy(cmd + 5, load + 5, cmd[4]);
  n = gp_wrap(&s, cmd, 5u + cmd[4], out, sizeof(out));
  snprintf(name, sizeof(name), "%s C-MAC, chained third command", tag);
  check(name, n == load_len && memcmp(out, load, n) == 0);
  gp_session_wipe(&s);

  /* One flipped cryptogram bit: the keys do not match. */
  uint8_t bad[64];
  memcpy(bad, resp, resp_len);
  bad[resp[11] == 2 ? 27 : 28] ^= 0x01;
  r = gp_session_open(&s, &keys, host, bad, resp_len, out, sizeof(out), &n);
  snprintf(name, sizeof(name), "%s wrong card cryptogram", tag);
  check(name, r == GP_ERR_CRYPTOGRAM && n == 0 && s.scp == 0);

  snprintf(name, sizeof(name), "%s short answer", tag);
  check(name, gp_session_open(&s, &keys, host, resp, resp_len - 1, out,
                              sizeof(out), &n) == GP_ERR_FORMAT);
}

static void test_scp(void) {
  test_session("SCP02", scp02_host, scp02_init_resp, sizeof(scp02_init_resp),
               scp02_ext_auth, sizeof(scp02_ext_auth), scp02_install,
               sizeof(scp02_install), scp02_load, sizeof(scp02_load));
  test_session("SCP03", scp03_host, scp03_init_resp, sizeof(scp03_init_resp),
               scp03_ext_auth, sizeof(scp03_ext_auth), scp03_install,
               sizeof(scp03_install), scp03_load, sizeof(scp03_load));

  gp_keys_t keys = default_keys();
  gp_session_t s;
  uint8_t out[GP_WRAPPED_MAX];
  size_t n = 0;
  uint8_t resp[64];
  memcpy(resp, scp03_init_resp, sizeof(scp03_init_resp));
  resp[12] = 0x71; /* S16 */
  check("SCP03 S16 refused",
        gp_session_open(&s, &keys, scp03_host, resp, sizeof(scp03_init_resp),
                        out, sizeof(out), &n) == GP_ERR_UNSUPPORTED);
  memcpy(resp, scp02_init_resp, sizeof(scp02_init_resp));
  resp[11] = 0x01;
  check("SCP01 refused",
        gp_session_open(&s, &keys, scp02_host, resp, sizeof(scp02_init_resp),
                        out, sizeof(out), &n) == GP_ERR_UNSUPPORTED);

  uint8_t cmd[5 + GP_BLOCK_MAX + 1] = {0x80, 0xE8, 0x00, 0x00, 0};
  memset(&s, 0, sizeof(s));
  check("wrap needs a session", gp_wrap(&s, cmd, 5, out, sizeof(out)) == 0);
  gp_session_open(&s, &keys, scp02_host, scp02_init_resp,
                  sizeof(scp02_init_resp), out, sizeof(out), &n);
  cmd[4] = 10;
  check("wrap checks Lc", gp_wrap(&s, cmd, 5 + 9, out, sizeof(out)) == 0);
  cmd[4] = GP_BLOCK_MAX;
  check("wrap takes 247 bytes",
        gp_wrap(&s, cmd, 5 + GP_BLOCK_MAX, out, sizeof(out)) == 260);
}

static void test_apdus(void) {
  uint8_t out[64];
  const uint8_t fci[] = {0x6F, 0x10, 0x84, 0x08, 0xA0, 0x00, 0x00, 0x01, 0x51,
                         0x00, 0x00, 0x00, 0xA5, 0x04, 0x9F, 0x65, 0x01, 0xFF};
  uint8_t aid[GP_AID_MAX];
  size_t aid_len = 0;
  check("FCI gives the ISD AID", gp_fci_aid(fci, sizeof(fci), aid, &aid_len) &&
                                     aid_len == 8 &&
                                     memcmp(aid, fci + 4, 8) == 0);
  check("FCI truncated", !gp_fci_aid(fci, 10, aid, &aid_len));
  check("FCI without 84",
        !gp_fci_aid((const uint8_t *)"\x6F\x03\xA5\x01\x00", 5, aid, &aid_len));

  size_t n = gp_apdu_select(NULL, 0, out, sizeof(out));
  check("select default",
        n == 5 && memcmp(out, "\x00\xA4\x04\x00\x00", 5) == 0);
  n = gp_apdu_select(SK_APPLET, sizeof(SK_APPLET), out, sizeof(out));
  check("select AID", n == 17 && out[4] == 11 && out[16] == 0x00);

  uint8_t blk[GP_LOAD_BLOCK];
  memset(blk, 0xAB, sizeof(blk));
  n = gp_apdu_load(3, true, blk, sizeof(blk), out, sizeof(out));
  check("load too small a buffer", n == 0);
  uint8_t big[5 + GP_LOAD_BLOCK];
  n = gp_apdu_load(3, true, blk, sizeof(blk), big, sizeof(big));
  check("load header", n == 5 + GP_LOAD_BLOCK && big[2] == 0x80 &&
                           big[3] == 3 && big[4] == GP_LOAD_BLOCK);
  check("load block fits one T=1 frame", 5 + GP_LOAD_BLOCK + 8 <= 254);
}

static void test_cap(void) {
  jc_cap_t cap;
  jc_cap_result_t r = jc_cap_parse(gp_cap_zip, sizeof(gp_cap_zip), &cap);
  check("CAP parses", r == JC_CAP_OK);
  check("CAP load file matches the reference",
        r == JC_CAP_OK && cap.load_file_len == sizeof(gp_load_file) &&
            memcmp(cap.load_file, gp_load_file, sizeof(gp_load_file)) == 0);
  check("CAP package and applet",
        r == JC_CAP_OK && cap.package.len == 10 &&
            memcmp(cap.package.aid, "SeedKeeper", 10) == 0 &&
            cap.package_major == 0 && cap.package_minor == 1 &&
            cap.applet_count == 1 &&
            jc_aid_equal(&cap.applets[0], SK_APPLET, sizeof(SK_APPLET)));
  jc_cap_free(&cap);

  uint8_t *zip = malloc(sizeof(gp_cap_zip));
  memcpy(zip, gp_cap_zip, sizeof(gp_cap_zip));
  /* Central directory entries: flip a stored CRC, rename a component. */
  size_t crc_at = 0, name_at = 0;
  for (size_t i = 0; i + 46 < sizeof(gp_cap_zip); i++) {
    if (memcmp(zip + i, "PK\x01\x02", 4) != 0)
      continue;
    size_t nl = zip[i + 28] | (zip[i + 29] << 8);
    if (nl >= 10 && memcmp(zip + i + 46 + nl - 10, "Method.cap", 10) == 0) {
      crc_at = i + 16;
      name_at = i + 46 + nl - 10;
    }
  }
  check("fixture has Method.cap", crc_at && name_at);
  zip[crc_at] ^= 0x01;
  check("CAP CRC mismatch",
        jc_cap_parse(zip, sizeof(gp_cap_zip), &cap) == JC_CAP_ERR_CRC);
  zip[crc_at] ^= 0x01;
  zip[name_at + 5] = 'X';
  check("CAP missing Method",
        jc_cap_parse(zip, sizeof(gp_cap_zip), &cap) == JC_CAP_ERR_MISSING);
  check("CAP truncated", jc_cap_parse(gp_cap_zip, sizeof(gp_cap_zip) - 1,
                                      &cap) == JC_CAP_ERR_ZIP);
  check("not a ZIP", jc_cap_parse((const uint8_t *)"0123456789012345678901234",
                                  25, &cap) == JC_CAP_ERR_ZIP);
  free(zip);
}

/* A card that expects an exact transcript. */
typedef struct {
  const gp_step_t *steps;
  size_t count;
  size_t at;
  bool mismatch;
  const uint8_t *override_resp; /* replaces the INIT UPDATE answer */
  size_t override_len;
} card_t;

static bool card_tx(void *ctx, const uint8_t *apdu, size_t apdu_len,
                    uint8_t *resp, size_t resp_cap, size_t *resp_len,
                    uint16_t *sw) {
  card_t *c = ctx;
  if (c->at >= c->count) {
    c->mismatch = true;
    return false;
  }
  const gp_step_t *st = &c->steps[c->at];
  if (apdu_len != st->cmd_len || memcmp(apdu, st->cmd, apdu_len) != 0) {
    printf("  step %zu: unexpected command\n", c->at);
    c->mismatch = true;
    return false;
  }
  const uint8_t *r = st->resp;
  size_t n = st->resp_len;
  if (c->at == 2 && c->override_resp) {
    r = c->override_resp;
    n = c->override_len;
  }
  if (n - 2 > resp_cap)
    return false;
  memcpy(resp, r, n - 2);
  *resp_len = n - 2;
  *sw = (uint16_t)((r[n - 2] << 8) | r[n - 1]);
  c->at++;
  return true;
}

static size_t progress_calls;
static void on_progress(void *ctx, size_t done, size_t total) {
  (void)ctx;
  (void)total;
  progress_calls = done;
}

static void run_install(const char *tag, const gp_step_t *steps, size_t count,
                        const uint8_t *host) {
  char name[80];
  jc_cap_t cap;
  gp_keys_t keys = default_keys();
  gp_install_report_t report;
  if (jc_cap_parse(gp_cap_zip, sizeof(gp_cap_zip), &cap) != JC_CAP_OK) {
    check("install fixture", false);
    return;
  }

  card_t card = {.steps = steps, .count = count};
  progress_calls = 0;
  gp_install_result_t r =
      gp_install_applet(card_tx, &card, &keys, host, &cap, SK_APPLET,
                        sizeof(SK_APPLET), on_progress, NULL, &report);
  snprintf(name, sizeof(name), "%s install, exact transcript", tag);
  check(name, r == GP_INSTALL_OK && !card.mismatch && card.at == count);
  snprintf(name, sizeof(name), "%s install report", tag);
  check(name, report.scp == (tag[4] == '2' ? 2 : 3) && report.blocks == 4 &&
                  progress_calls == 4);

  /* Wrong keys: stop after INITIALIZE UPDATE, never authenticate. */
  uint8_t bad[64];
  memcpy(bad, steps[2].resp, steps[2].resp_len);
  bad[steps[2].resp_len - 3] ^= 0x01; /* last cryptogram byte, before SW */
  if (tag[4] == '3')
    bad[steps[2].resp_len - 6] ^= 0x01, bad[steps[2].resp_len - 3] ^= 0x01;
  card = (card_t){.steps = steps,
                  .count = count,
                  .override_resp = bad,
                  .override_len = steps[2].resp_len};
  r = gp_install_applet(card_tx, &card, &keys, host, &cap, SK_APPLET,
                        sizeof(SK_APPLET), NULL, NULL, &report);
  snprintf(name, sizeof(name), "%s wrong keys stop before authenticating", tag);
  check(name, r == GP_INSTALL_KEYS && card.at == 3 && !card.mismatch);

  jc_cap_free(&cap);
}

static void test_install(void) {
  run_install("SCP02", scp02_steps,
              sizeof(scp02_steps) / sizeof(scp02_steps[0]), scp02_host);
  run_install("SCP03", scp03_steps,
              sizeof(scp03_steps) / sizeof(scp03_steps[0]), scp03_host);

  /* The applet already answers: one SELECT, nothing else. */
  jc_cap_t cap;
  gp_keys_t keys = default_keys();
  if (jc_cap_parse(gp_cap_zip, sizeof(gp_cap_zip), &cap) != JC_CAP_OK)
    return;
  const uint8_t ok[] = {0x90, 0x00};
  gp_step_t present[] = {{scp02_steps[0].cmd, scp02_steps[0].cmd_len, ok, 2}};
  card_t card = {.steps = present, .count = 1};
  gp_install_result_t r =
      gp_install_applet(card_tx, &card, &keys, scp02_host, &cap, SK_APPLET,
                        sizeof(SK_APPLET), NULL, NULL, NULL);
  check("installed applet is left alone",
        r == GP_INSTALL_PRESENT && card.at == 1);
  jc_cap_free(&cap);
}

static void test_real_cap(const char *path, const char *want) {
  FILE *f = fopen(path, "rb");
  if (!f) {
    check("real CAP readable", false);
    return;
  }
  fseek(f, 0, SEEK_END);
  long len = ftell(f);
  fseek(f, 0, SEEK_SET);
  uint8_t *buf = malloc((size_t)len);
  size_t got = fread(buf, 1, (size_t)len, f);
  fclose(f);
  jc_cap_t cap;
  jc_cap_result_t r = jc_cap_parse(buf, got, &cap);
  check("real CAP parses", r == JC_CAP_OK);
  if (r == JC_CAP_OK) {
    uint8_t digest[32];
    char hex[65];
    size_t head = cap.load_file_len - cap.code_len;
    if (crypto_sha256(cap.load_file + head, cap.code_len, digest) != CRYPTO_OK)
      digest[0] ^= 0xFF;
    for (int i = 0; i < 32; i++)
      snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    printf("  code %zu bytes, %zu LOAD blocks, sha256 %s\n", cap.code_len,
           (cap.load_file_len + GP_LOAD_BLOCK - 1) / GP_LOAD_BLOCK, hex);
    check("real CAP code hash", strcmp(hex, want) == 0);
    jc_cap_free(&cap);
  }
  free(buf);
}

int main(int argc, char **argv) {
  printf("=== GlobalPlatform tests ===\n\n");
  test_scp();
  test_apdus();
  test_cap();
  test_install();
  if (argc == 3)
    test_real_cap(argv[1], argv[2]);
  printf("\nResults: %d passed, %d failed\n", tests_run - tests_failed,
         tests_failed);
  return tests_failed == 0 ? 0 : 1;
}
