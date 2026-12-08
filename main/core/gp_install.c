#include "gp_install.h"

#include "../utils/secure_mem.h"

#include <string.h>

/* GP 2.2 ISD, then the older Visa/JCOP one. */
static const uint8_t ISD_GP[] = {0xA0, 0x00, 0x00, 0x01,
                                 0x51, 0x00, 0x00, 0x00};
static const uint8_t ISD_OLD[] = {0xA0, 0x00, 0x00, 0x00,
                                  0x03, 0x00, 0x00, 0x00};

#define SW_OK 0x9000

typedef struct {
  gp_transmit_fn tx;
  void *ctx;
  uint8_t resp[258];
  size_t resp_len;
  uint16_t sw;
} link_t;

static bool send(link_t *l, const uint8_t *apdu, size_t len) {
  l->resp_len = 0;
  l->sw = 0;
  return l->tx(l->ctx, apdu, len, l->resp, sizeof(l->resp), &l->resp_len,
               &l->sw);
}

const char *gp_install_result_str(gp_install_result_t r) {
  switch (r) {
  case GP_INSTALL_OK:
    return "Installed.";
  case GP_INSTALL_IO:
    return "The reader failed.";
  case GP_INSTALL_PRESENT:
    return "The applet is already installed. Nothing was changed.";
  case GP_INSTALL_NO_ISD:
    return "No card manager answered. Is this a blank JavaCard?";
  case GP_INSTALL_LOCKED:
    return "The card manager is locked.";
  case GP_INSTALL_UNSUPPORTED:
    return "This card's secure channel is not supported.";
  case GP_INSTALL_KEYS:
    return "The card does not use the default keys. Nothing was sent. Do "
           "not retry: card managers lock after a few failures.";
  case GP_INSTALL_AUTH:
    return "The card refused authentication. Do not retry.";
  case GP_INSTALL_LOAD:
    return "The card refused the applet code.";
  case GP_INSTALL_INSTALL:
    return "The card refused to create the applet.";
  case GP_INSTALL_VERIFY:
    return "The applet was installed but does not answer.";
  case GP_INSTALL_ERR:
    return "Internal error.";
  }
  return "Unknown error.";
}

static gp_install_result_t select_isd(link_t *l, uint8_t isd[GP_AID_MAX],
                                      size_t *isd_len) {
  uint8_t apdu[5 + GP_AID_MAX + 1];
  size_t n = gp_apdu_select(NULL, 0, apdu, sizeof(apdu));
  if (!send(l, apdu, n))
    return GP_INSTALL_IO;
  if (l->sw == SW_OK && gp_fci_aid(l->resp, l->resp_len, isd, isd_len))
    return GP_INSTALL_OK;

  const uint8_t *known[] = {ISD_GP, ISD_OLD};
  for (size_t k = 0; k < 2; k++) {
    n = gp_apdu_select(known[k], 8, apdu, sizeof(apdu));
    if (!send(l, apdu, n))
      return GP_INSTALL_IO;
    if (l->sw == SW_OK) {
      memcpy(isd, known[k], 8);
      *isd_len = 8;
      return GP_INSTALL_OK;
    }
  }
  return GP_INSTALL_NO_ISD;
}

static gp_install_result_t send_wrapped(link_t *l, gp_session_t *s,
                                        const uint8_t *apdu, size_t len,
                                        gp_install_result_t refused) {
  uint8_t out[GP_WRAPPED_MAX];
  size_t n = gp_wrap(s, apdu, len, out, sizeof(out));
  if (!n)
    return GP_INSTALL_ERR;
  bool ok = send(l, out, n);
  secure_memzero(out, sizeof(out));
  if (!ok)
    return GP_INSTALL_IO;
  return l->sw == SW_OK ? GP_INSTALL_OK : refused;
}

gp_install_result_t
gp_install_applet(gp_transmit_fn tx, void *ctx, const gp_keys_t *keys,
                  const uint8_t host[GP_CHALLENGE_LEN], const jc_cap_t *cap,
                  const uint8_t *applet, size_t applet_len,
                  gp_progress_fn progress, void *progress_ctx,
                  gp_install_report_t *report) {
  gp_install_report_t scratch;
  if (!report)
    report = &scratch;
  memset(report, 0, sizeof(*report));
  if (!tx || !keys || !host || !cap || !cap->load_file || !cap->load_file_len ||
      !applet || applet_len < 5 || applet_len > GP_AID_MAX)
    return GP_INSTALL_ERR;

  link_t l = {.tx = tx, .ctx = ctx};
  gp_session_t s;
  uint8_t apdu[5 + GP_BLOCK_MAX];
  uint8_t isd[GP_AID_MAX];
  size_t isd_len = 0;
  size_t n;
  gp_install_result_t r;
  memset(&s, 0, sizeof(s));

  /* 1. Leave an installed applet alone. */
  n = gp_apdu_select(applet, applet_len, apdu, sizeof(apdu));
  if (!send(&l, apdu, n)) {
    r = GP_INSTALL_IO;
    goto out;
  }
  if (l.sw == SW_OK) {
    r = GP_INSTALL_PRESENT;
    goto out;
  }

  /* 2. Card manager. */
  r = select_isd(&l, isd, &isd_len);
  if (r != GP_INSTALL_OK)
    goto out;

  /* 3. INITIALIZE UPDATE and the card cryptogram. */
  n = gp_apdu_initialize_update(host, apdu, sizeof(apdu));
  if (!send(&l, apdu, n)) {
    r = GP_INSTALL_IO;
    goto out;
  }
  if (l.sw == 0x6982 || l.sw == 0x6983) {
    r = GP_INSTALL_LOCKED;
    goto out;
  }
  if (l.sw != SW_OK) {
    /* 6A88: no key set with the default version. */
    r = l.sw == 0x6A88   ? GP_INSTALL_KEYS
        : l.sw == 0x6700 ? GP_INSTALL_UNSUPPORTED
                         : GP_INSTALL_AUTH;
    goto out;
  }
  if (l.resp_len >= 12)
    report->scp = l.resp[11];

  uint8_t ext[GP_WRAPPED_MAX];
  size_t ext_len = 0;
  gp_result_t g = gp_session_open(&s, keys, host, l.resp, l.resp_len, ext,
                                  sizeof(ext), &ext_len);
  if (g != GP_OK) {
    secure_memzero(ext, sizeof(ext));
    r = g == GP_ERR_CRYPTOGRAM    ? GP_INSTALL_KEYS
        : g == GP_ERR_UNSUPPORTED ? GP_INSTALL_UNSUPPORTED
        : g == GP_ERR_FORMAT      ? GP_INSTALL_UNSUPPORTED
                                  : GP_INSTALL_ERR;
    goto out;
  }
  report->i = s.i;

  /* 4. Authenticate, load, install. */
  bool sent = send(&l, ext, ext_len);
  secure_memzero(ext, sizeof(ext));
  if (!sent) {
    r = GP_INSTALL_IO;
    goto out;
  }
  if (l.sw != SW_OK) {
    r = GP_INSTALL_AUTH;
    goto out;
  }

  n = gp_apdu_install_for_load(cap->package.aid, cap->package.len, isd, isd_len,
                               apdu, sizeof(apdu));
  r = n ? send_wrapped(&l, &s, apdu, n, GP_INSTALL_LOAD) : GP_INSTALL_ERR;
  if (r != GP_INSTALL_OK)
    goto out;

  size_t total = (cap->load_file_len + GP_LOAD_BLOCK - 1) / GP_LOAD_BLOCK;
  if (total > 256) {
    r = GP_INSTALL_ERR;
    goto out;
  }
  for (size_t b = 0; b < total; b++) {
    size_t off = b * GP_LOAD_BLOCK;
    size_t len = cap->load_file_len - off;
    if (len > GP_LOAD_BLOCK)
      len = GP_LOAD_BLOCK;
    n = gp_apdu_load((uint8_t)b, b + 1 == total, cap->load_file + off, len,
                     apdu, sizeof(apdu));
    r = n ? send_wrapped(&l, &s, apdu, n, GP_INSTALL_LOAD) : GP_INSTALL_ERR;
    if (r != GP_INSTALL_OK)
      goto out;
    report->blocks = b + 1;
    if (progress)
      progress(progress_ctx, b + 1, total);
  }

  n = gp_apdu_install_for_install(cap->package.aid, cap->package.len, applet,
                                  applet_len, apdu, sizeof(apdu));
  r = n ? send_wrapped(&l, &s, apdu, n, GP_INSTALL_INSTALL) : GP_INSTALL_ERR;
  if (r != GP_INSTALL_OK)
    goto out;

  /* 5. The applet answers. This also ends the card manager session. */
  n = gp_apdu_select(applet, applet_len, apdu, sizeof(apdu));
  if (!send(&l, apdu, n)) {
    r = GP_INSTALL_IO;
    goto out;
  }
  r = l.sw == SW_OK ? GP_INSTALL_OK : GP_INSTALL_VERIFY;

out:
  if (r != GP_INSTALL_OK && r != GP_INSTALL_IO)
    report->sw = l.sw;
  gp_session_wipe(&s);
  secure_memzero(l.resp, sizeof(l.resp));
  return r;
}
