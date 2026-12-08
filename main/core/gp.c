#include "gp.h"

#include "../utils/secure_mem.h"
#include "crypto_utils.h"

#include <string.h>

const uint8_t GP_DEFAULT_KEY[GP_KEY_LEN] = {0x40, 0x41, 0x42, 0x43, 0x44, 0x45,
                                            0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B,
                                            0x4C, 0x4D, 0x4E, 0x4F};

#define CLA_GP 0x80
#define INS_INITIALIZE_UPDATE 0x50
#define INS_EXTERNAL_AUTHENTICATE 0x82
#define INS_INSTALL 0xE6
#define INS_LOAD 0xE8
#define SECURITY_CMAC 0x01

/* Room for the largest padded MAC input: a 255-byte wrapped command. */
#define MAC_INPUT_MAX (16 + 5 + GP_BLOCK_MAX + 16)

void gp_session_wipe(gp_session_t *s) {
  if (s)
    secure_memzero(s, sizeof(*s));
}

size_t gp_apdu_select(const uint8_t *aid, size_t aid_len, uint8_t *out,
                      size_t cap) {
  if (!out || aid_len > GP_AID_MAX || (aid_len && !aid))
    return 0;
  size_t n = aid_len ? 5 + aid_len + 1 : 5;
  if (cap < n)
    return 0;
  out[0] = 0x00;
  out[1] = 0xA4;
  out[2] = 0x04;
  out[3] = 0x00;
  if (!aid_len) {
    out[4] = 0x00; /* Le: the default application's FCI */
    return n;
  }
  out[4] = (uint8_t)aid_len;
  memcpy(out + 5, aid, aid_len);
  out[5 + aid_len] = 0x00;
  return n;
}

bool gp_fci_aid(const uint8_t *fci, size_t len, uint8_t aid[GP_AID_MAX],
                size_t *aid_len) {
  if (!fci || !aid || !aid_len || len < 2 || fci[0] != 0x6F)
    return false;
  size_t body = fci[1];
  size_t at = 2;
  if (body == 0x81) {
    if (len < 3)
      return false;
    body = fci[2];
    at = 3;
  } else if (body > 0x7F) {
    return false;
  }
  if (at + body > len)
    return false;
  size_t end = at + body;
  while (at + 2 <= end) {
    uint8_t tag = fci[at];
    size_t n = fci[at + 1];
    if (n > 0x7F || at + 2 + n > end)
      return false;
    if (tag == 0x84) {
      if (n < 5 || n > GP_AID_MAX)
        return false;
      memcpy(aid, fci + at + 2, n);
      *aid_len = n;
      return true;
    }
    at += 2 + n;
  }
  return false;
}

size_t gp_apdu_initialize_update(const uint8_t host[GP_CHALLENGE_LEN],
                                 uint8_t *out, size_t cap) {
  if (!host || !out || cap < 5 + GP_CHALLENGE_LEN + 1)
    return 0;
  out[0] = CLA_GP;
  out[1] = INS_INITIALIZE_UPDATE;
  out[2] = 0x00;
  out[3] = 0x00;
  out[4] = GP_CHALLENGE_LEN;
  memcpy(out + 5, host, GP_CHALLENGE_LEN);
  out[5 + GP_CHALLENGE_LEN] = 0x00;
  return 5 + GP_CHALLENGE_LEN + 1;
}

/* ISO 7816-4 padding: 80 then zeros up to the next multiple of `bs`, always
 * adding at least one byte. Returns the padded length. */
static size_t pad80(uint8_t *buf, size_t len, size_t bs) {
  size_t total = (len / bs + 1) * bs;
  buf[len] = 0x80;
  memset(buf + len + 1, 0, total - len - 1);
  return total;
}

/* --- SCP02 --- */

/* Full 3DES-CBC MAC with a zero IV, used for the cryptograms. */
static bool mac_3des(const uint8_t key[16], const uint8_t *data, size_t len,
                     uint8_t mac[8]) {
  uint8_t buf[32];
  uint8_t out[32];
  const uint8_t zero[8] = {0};
  if (len >= sizeof(buf))
    return false;
  memcpy(buf, data, len);
  size_t n = pad80(buf, len, 8);
  bool ok = crypto_des3_cbc_encrypt(key, zero, buf, n, out) == CRYPTO_OK;
  if (ok)
    memcpy(mac, out + n - 8, 8);
  secure_memzero(buf, sizeof(buf));
  secure_memzero(out, sizeof(out));
  return ok;
}

/* ISO 9797-1 MAC algorithm 3: single DES-CBC under K1 up to the last
 * block, then 3DES on the last block. `buf` holds `len` bytes and has room
 * for the padding; it is clobbered. */
static bool mac_retail(const uint8_t key[16], uint8_t *buf, size_t len,
                       const uint8_t icv[8], uint8_t mac[8]) {
  size_t n = pad80(buf, len, 8);
  uint8_t iv[8];
  memcpy(iv, icv, 8);
  bool ok = true;
  if (n > 8) {
    ok = crypto_des_cbc_encrypt(key, iv, buf, n - 8, buf) == CRYPTO_OK;
    if (ok)
      memcpy(iv, buf + n - 16, 8);
  }
  if (ok)
    ok = crypto_des3_cbc_encrypt(key, iv, buf + n - 8, 8, mac) == CRYPTO_OK;
  secure_memzero(iv, sizeof(iv));
  return ok;
}

static bool scp02_session_key(const uint8_t key[16], uint8_t c0, uint8_t c1,
                              const uint8_t seq[2], uint8_t out[16]) {
  uint8_t data[16] = {c0, c1, seq[0], seq[1]};
  const uint8_t zero[8] = {0};
  bool ok = crypto_des3_cbc_encrypt(key, zero, data, 16, out) == CRYPTO_OK;
  secure_memzero(data, sizeof(data));
  return ok;
}

static gp_result_t scp02_open(gp_session_t *s, const gp_keys_t *keys,
                              const uint8_t host[8], const uint8_t *resp,
                              size_t len, uint8_t host_cgram[8]) {
  if (len != 28)
    return GP_ERR_FORMAT;
  /* seq(2) || card challenge(6) is the 8-byte card challenge of the MACs. */
  const uint8_t *seq = resp + 12;
  const uint8_t *card = resp + 12;
  const uint8_t *card_cgram = resp + 20;
  uint8_t s_enc[16];
  uint8_t data[16];
  uint8_t mine[8];
  gp_result_t r = GP_ERR_CRYPTO;

  if (!scp02_session_key(keys->enc, 0x01, 0x82, seq, s_enc) ||
      !scp02_session_key(keys->mac, 0x01, 0x01, seq, s->s_mac))
    goto out;
  memcpy(data, host, 8);
  memcpy(data + 8, card, 8);
  if (!mac_3des(s_enc, data, 16, mine))
    goto out;
  if (secure_memcmp(mine, card_cgram, 8) != 0) {
    r = GP_ERR_CRYPTOGRAM;
    goto out;
  }
  memcpy(data, card, 8);
  memcpy(data + 8, host, 8);
  if (!mac_3des(s_enc, data, 16, host_cgram))
    goto out;
  s->i = 0x55;
  r = GP_OK;

out:
  secure_memzero(s_enc, sizeof(s_enc));
  secure_memzero(data, sizeof(data));
  secure_memzero(mine, sizeof(mine));
  return r;
}

static bool scp02_mac(gp_session_t *s, uint8_t *buf, size_t len,
                      uint8_t mac[8]) {
  uint8_t icv[8] = {0};
  const uint8_t zero[8] = {0};
  bool ok = true;
  /* The first command (EXTERNAL AUTHENTICATE) uses a zero ICV. Later ones
   * encrypt the previous MAC with K1 of the MAC key (i=55). */
  if (s->started)
    ok = crypto_des_cbc_encrypt(s->s_mac, zero, s->chain, 8, icv) == CRYPTO_OK;
  if (ok)
    ok = mac_retail(s->s_mac, buf, len, icv, mac);
  if (ok) {
    memcpy(s->chain, mac, 8);
    s->started = true;
  }
  secure_memzero(icv, sizeof(icv));
  return ok;
}

/* --- SCP03 --- */

/* GP 2.2 Amendment D KDF, one CMAC block: label(11) || constant || 00 ||
 * L(2) || counter 01 || context. `bits` is 64 or 128. */
static bool scp03_kdf(const uint8_t key[16], uint8_t constant,
                      const uint8_t *context, size_t context_len, uint16_t bits,
                      uint8_t *out) {
  uint8_t data[16 + 32];
  uint8_t mac[CRYPTO_AES_CMAC_SIZE];
  if (context_len > 32 || (bits != 64 && bits != 128))
    return false;
  memset(data, 0, 11);
  data[11] = constant;
  data[12] = 0x00;
  data[13] = (uint8_t)(bits >> 8);
  data[14] = (uint8_t)bits;
  data[15] = 0x01;
  memcpy(data + 16, context, context_len);
  bool ok = crypto_aes_cmac(key, GP_KEY_LEN, data, 16 + context_len, mac) ==
            CRYPTO_OK;
  if (ok)
    memcpy(out, mac, bits / 8);
  secure_memzero(data, sizeof(data));
  secure_memzero(mac, sizeof(mac));
  return ok;
}

static gp_result_t scp03_open(gp_session_t *s, const gp_keys_t *keys,
                              const uint8_t host[8], const uint8_t *resp,
                              size_t len, uint8_t host_cgram[8]) {
  if (len < 13)
    return GP_ERR_FORMAT;
  uint8_t i = resp[12];
  /* S16 mode doubles the challenges. GPPro switches to it on 6700. */
  if (i & 0x01)
    return GP_ERR_UNSUPPORTED;
  if (len != ((i & 0x10) ? 32u : 29u))
    return GP_ERR_FORMAT;
  const uint8_t *card = resp + 13;
  const uint8_t *card_cgram = resp + 21;
  uint8_t context[16];
  uint8_t mine[8];
  gp_result_t r = GP_ERR_CRYPTO;

  memcpy(context, host, 8);
  memcpy(context + 8, card, 8);
  if (!scp03_kdf(keys->mac, 0x06, context, 16, 128, s->s_mac) ||
      !scp03_kdf(s->s_mac, 0x00, context, 16, 64, mine))
    goto out;
  if (secure_memcmp(mine, card_cgram, 8) != 0) {
    r = GP_ERR_CRYPTOGRAM;
    goto out;
  }
  if (!scp03_kdf(s->s_mac, 0x01, context, 16, 64, host_cgram))
    goto out;
  s->i = i;
  r = GP_OK;

out:
  secure_memzero(context, sizeof(context));
  secure_memzero(mine, sizeof(mine));
  return r;
}

static bool scp03_mac(gp_session_t *s, uint8_t *buf, size_t len,
                      uint8_t mac[8]) {
  /* buf = chaining value || modified command; see gp_wrap. */
  uint8_t full[CRYPTO_AES_CMAC_SIZE];
  memcpy(buf, s->chain, 16);
  bool ok = crypto_aes_cmac(s->s_mac, GP_KEY_LEN, buf, len, full) == CRYPTO_OK;
  if (ok) {
    memcpy(s->chain, full, 16);
    memcpy(mac, full, 8);
  }
  secure_memzero(full, sizeof(full));
  return ok;
}

/* --- Session --- */

gp_result_t gp_session_open(gp_session_t *s, const gp_keys_t *keys,
                            const uint8_t host[GP_CHALLENGE_LEN],
                            const uint8_t *resp, size_t resp_len,
                            uint8_t *ext_auth, size_t cap, size_t *ext_len) {
  if (!s || !keys || !host || !resp || !ext_auth || !ext_len)
    return GP_ERR_ARG;
  gp_session_wipe(s);
  *ext_len = 0;
  if (resp_len < 12)
    return GP_ERR_FORMAT;

  uint8_t host_cgram[8];
  gp_result_t r;
  s->key_version = resp[10];
  s->scp = resp[11];
  if (s->scp == 0x02)
    r = scp02_open(s, keys, host, resp, resp_len, host_cgram);
  else if (s->scp == 0x03)
    r = scp03_open(s, keys, host, resp, resp_len, host_cgram);
  else
    r = GP_ERR_UNSUPPORTED;

  if (r == GP_OK) {
    uint8_t cmd[5 + 8] = {CLA_GP, INS_EXTERNAL_AUTHENTICATE, SECURITY_CMAC,
                          0x00, 8};
    memcpy(cmd + 5, host_cgram, 8);
    *ext_len = gp_wrap(s, cmd, sizeof(cmd), ext_auth, cap);
    secure_memzero(cmd, sizeof(cmd));
    if (!*ext_len)
      r = GP_ERR_CRYPTO;
  }
  secure_memzero(host_cgram, sizeof(host_cgram));
  if (r != GP_OK)
    gp_session_wipe(s);
  return r;
}

size_t gp_wrap(gp_session_t *s, const uint8_t *apdu, size_t apdu_len,
               uint8_t *out, size_t cap) {
  if (!s || !apdu || !out || (s->scp != 0x02 && s->scp != 0x03))
    return 0;
  if (apdu_len != 4 && (apdu_len < 5 || apdu[4] != apdu_len - 5))
    return 0;
  size_t data_len = apdu_len > 4 ? apdu_len - 5 : 0;
  if (data_len > GP_BLOCK_MAX || cap < 5 + data_len + 8)
    return 0;

  /* SCP03 MACs chaining value || header || data; SCP02 header || data. The
   * header is the modified one: secure-messaging bit and Lc + 8. */
  uint8_t buf[MAC_INPUT_MAX];
  size_t at = s->scp == 0x03 ? 16 : 0;
  buf[at] = (uint8_t)(apdu[0] | 0x04);
  buf[at + 1] = apdu[1];
  buf[at + 2] = apdu[2];
  buf[at + 3] = apdu[3];
  buf[at + 4] = (uint8_t)(data_len + 8);
  if (data_len)
    memcpy(buf + at + 5, apdu + 5, data_len);
  size_t mac_len = at + 5 + data_len;

  uint8_t mac[8];
  memcpy(out, buf + at, 5 + data_len);
  bool ok = s->scp == 0x02 ? scp02_mac(s, buf, mac_len, mac)
                           : scp03_mac(s, buf, mac_len, mac);
  secure_memzero(buf, sizeof(buf));
  if (!ok) {
    secure_memzero(out, 5 + data_len);
    return 0;
  }
  memcpy(out + 5 + data_len, mac, 8);
  secure_memzero(mac, sizeof(mac));
  return 5 + data_len + 8;
}

/* --- Card content management --- */

static size_t put_lv(uint8_t *out, size_t at, const uint8_t *v, size_t n) {
  out[at] = (uint8_t)n;
  if (n)
    memcpy(out + at + 1, v, n);
  return at + 1 + n;
}

size_t gp_apdu_install_for_load(const uint8_t *package, size_t package_len,
                                const uint8_t *isd, size_t isd_len,
                                uint8_t *out, size_t cap) {
  if (!package || !isd || !out || package_len < 5 || package_len > GP_AID_MAX ||
      isd_len < 5 || isd_len > GP_AID_MAX)
    return 0;
  size_t data_len = 1 + package_len + 1 + isd_len + 3;
  if (cap < 5 + data_len)
    return 0;
  out[0] = CLA_GP;
  out[1] = INS_INSTALL;
  out[2] = 0x02;
  out[3] = 0x00;
  out[4] = (uint8_t)data_len;
  size_t at = put_lv(out, 5, package, package_len);
  at = put_lv(out, at, isd, isd_len);
  out[at++] = 0x00; /* load file data block hash */
  out[at++] = 0x00; /* load parameters */
  out[at++] = 0x00; /* load token */
  return at;
}

size_t gp_apdu_load(uint8_t index, bool last, const uint8_t *block,
                    size_t block_len, uint8_t *out, size_t cap) {
  if (!block || !out || block_len == 0 || block_len > GP_BLOCK_MAX ||
      cap < 5 + block_len)
    return 0;
  out[0] = CLA_GP;
  out[1] = INS_LOAD;
  out[2] = last ? 0x80 : 0x00;
  out[3] = index;
  out[4] = (uint8_t)block_len;
  memcpy(out + 5, block, block_len);
  return 5 + block_len;
}

size_t gp_apdu_install_for_install(const uint8_t *package, size_t package_len,
                                   const uint8_t *applet, size_t applet_len,
                                   uint8_t *out, size_t cap) {
  if (!package || !applet || !out || package_len < 5 ||
      package_len > GP_AID_MAX || applet_len < 5 || applet_len > GP_AID_MAX)
    return 0;
  /* package || module || instance || privileges(1) 00 || params C9 00 ||
   * token 00 */
  size_t data_len = 1 + package_len + 2 * (1 + applet_len) + 2 + 3 + 1;
  if (cap < 5 + data_len)
    return 0;
  out[0] = CLA_GP;
  out[1] = INS_INSTALL;
  out[2] = 0x0C; /* for install | make selectable */
  out[3] = 0x00;
  out[4] = (uint8_t)data_len;
  size_t at = put_lv(out, 5, package, package_len);
  at = put_lv(out, at, applet, applet_len);
  at = put_lv(out, at, applet, applet_len);
  out[at++] = 0x01;
  out[at++] = 0x00; /* no privileges */
  out[at++] = 0x02;
  out[at++] = 0xC9; /* empty application parameters */
  out[at++] = 0x00;
  out[at++] = 0x00; /* install token */
  return at;
}
