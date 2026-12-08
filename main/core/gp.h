/*
 * GlobalPlatform card manager: SCP02 and SCP03 secure channels with C-MAC,
 * and the APDUs that load and install an applet.
 *
 * Byte layouts and derivations follow GlobalPlatformPro (GPSession,
 * GPCrypto, PlaintextKeys, SCP02Wrapper, SCP03Wrapper):
 *  - SCP02, i=55 (JCOP3, e.g. J3H145): session keys are 3DES-CBC of
 *    constant || sequence counter || zeros. The C-MAC is the ISO 9797-1
 *    "retail" MAC on the modified APDU, and from the second command on its
 *    ICV is DES-encrypted with the first half of the MAC key.
 *  - SCP03, S8 mode (JCOP4, e.g. J3R180): session keys and cryptograms come
 *    from the AES-CMAC counter-mode KDF. The C-MAC chains a 16-byte value.
 * Only C-MAC is used (security level 01): LOAD data is public applet code,
 * and the MAC stops anyone on the wire from changing it.
 *
 * This file builds and checks messages. It does not talk to the reader.
 */

#ifndef GP_H
#define GP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GP_KEY_LEN 16
#define GP_CHALLENGE_LEN 8
#define GP_AID_MAX 16
/* A wrapped command carries 8 bytes of MAC and still fits a short Lc. */
#define GP_BLOCK_MAX (255 - 8)
#define GP_WRAPPED_MAX (5 + 255)
/* LOAD data per block. The SEC1210 driver sends an APDU as one T=1 block
 * of at most 254 bytes: 5 + 240 + 8 = 253. */
#define GP_LOAD_BLOCK 240

/* The keys printed on blank development cards: 40 41 ... 4F. */
extern const uint8_t GP_DEFAULT_KEY[GP_KEY_LEN];

typedef struct {
  uint8_t enc[GP_KEY_LEN];
  uint8_t mac[GP_KEY_LEN];
} gp_keys_t;

typedef enum {
  GP_OK = 0,
  GP_ERR_ARG,
  GP_ERR_FORMAT,      /* INITIALIZE UPDATE answer has the wrong shape */
  GP_ERR_UNSUPPORTED, /* SCP01, SCP03 S16, or another protocol */
  GP_ERR_CRYPTOGRAM,  /* wrong keys: do not retry, the card counts these */
  GP_ERR_CRYPTO,
} gp_result_t;

typedef struct {
  uint8_t scp; /* 2 or 3 */
  uint8_t key_version;
  uint8_t i; /* SCP03 "i" parameter; 0x55 assumed for SCP02 */
  uint8_t s_mac[GP_KEY_LEN];
  uint8_t chain[16]; /* SCP02: ICV (8 bytes used). SCP03: MAC chaining. */
  bool started;      /* SCP02: the first C-MAC uses a zero ICV */
} gp_session_t;

void gp_session_wipe(gp_session_t *s);

/* SELECT by AID (CLA 00). An empty AID selects the default application,
 * which on a card manager is the ISD. */
size_t gp_apdu_select(const uint8_t *aid, size_t aid_len, uint8_t *out,
                      size_t cap);

/* The ISD AID in a SELECT answer: FCI template 6F, tag 84. */
bool gp_fci_aid(const uint8_t *fci, size_t len, uint8_t aid[GP_AID_MAX],
                size_t *aid_len);

/* INITIALIZE UPDATE, key version 0 (the card's default set). */
size_t gp_apdu_initialize_update(const uint8_t host[GP_CHALLENGE_LEN],
                                 uint8_t *out, size_t cap);

/*
 * Check the card's INITIALIZE UPDATE answer and open the session. On
 * GP_OK, `ext_auth` holds the C-MACed EXTERNAL AUTHENTICATE to send next.
 * On GP_ERR_CRYPTOGRAM the card does not know these keys: nothing must be
 * sent, since cards lock their manager after a few failed authentications.
 */
gp_result_t gp_session_open(gp_session_t *s, const gp_keys_t *keys,
                            const uint8_t host[GP_CHALLENGE_LEN],
                            const uint8_t *resp, size_t resp_len,
                            uint8_t *ext_auth, size_t cap, size_t *ext_len);

/* C-MAC a case 1 or 3 command: CLA INS P1 P2 [Lc data], data at most
 * GP_BLOCK_MAX bytes. Returns the wrapped length, or 0. */
size_t gp_wrap(gp_session_t *s, const uint8_t *apdu, size_t apdu_len,
               uint8_t *out, size_t cap);

/* INSTALL [for load]: package AID, ISD AID, no hash, no parameters, no
 * token. Unwrapped. */
size_t gp_apdu_install_for_load(const uint8_t *package, size_t package_len,
                                const uint8_t *isd, size_t isd_len,
                                uint8_t *out, size_t cap);

/* LOAD block `index` (P2), with P1 0x80 on the last one. Unwrapped. */
size_t gp_apdu_load(uint8_t index, bool last, const uint8_t *block,
                    size_t block_len, uint8_t *out, size_t cap);

/* INSTALL [for install and make selectable]: instance AID = applet AID, no
 * privileges, empty application parameters (C9 00), no token. Unwrapped. */
size_t gp_apdu_install_for_install(const uint8_t *package, size_t package_len,
                                   const uint8_t *applet, size_t applet_len,
                                   uint8_t *out, size_t cap);

#endif
