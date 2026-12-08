/*
 * Backup check for a new mnemonic: every word, in a random order, picked
 * among MNEMONIC_QUIZ_CHOICES candidates. The decoys are distinct BIP39
 * words other than the right one. Words are wordlist indices (0-2047);
 * the page maps them to text. Randomness comes from the caller, so the
 * order and the choices can be tested.
 */

#ifndef MNEMONIC_QUIZ_H
#define MNEMONIC_QUIZ_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MNEMONIC_QUIZ_CHOICES 6
#define MNEMONIC_QUIZ_MAX_WORDS 24
#define MNEMONIC_QUIZ_WORDLIST 2048

/* Fills `buf` with random bytes. Returns true on success. */
typedef bool (*mnemonic_quiz_rng_t)(uint8_t *buf, size_t len);

typedef enum {
  MNEMONIC_QUIZ_WRONG = 0,
  MNEMONIC_QUIZ_NEXT,
  MNEMONIC_QUIZ_DONE,
} mnemonic_quiz_step_t;

typedef struct {
  uint16_t words[MNEMONIC_QUIZ_MAX_WORDS];
  uint8_t order[MNEMONIC_QUIZ_MAX_WORDS]; /* positions, 0-based */
  uint8_t count;
  uint8_t step; /* index into order */
  uint16_t choices[MNEMONIC_QUIZ_CHOICES];
  uint8_t answer; /* slot of the right word in choices */
  mnemonic_quiz_rng_t rng;
} mnemonic_quiz_t;

/* Uniform in [0, n) by rejection sampling. False if the RNG fails. */
bool mnemonic_quiz_random_below(mnemonic_quiz_rng_t rng, uint16_t n,
                                uint16_t *out);

/* Shuffle the positions and prepare the first question. `count` is 12, 15,
 * 18, 21 or 24, each word below MNEMONIC_QUIZ_WORDLIST. Wipes `q` on
 * failure. */
bool mnemonic_quiz_start(mnemonic_quiz_t *q, const uint16_t *words,
                         size_t count, mnemonic_quiz_rng_t rng);

/* The position (0-based) asked now. */
uint8_t mnemonic_quiz_position(const mnemonic_quiz_t *q);

/* Check the slot the user picked. On NEXT the next question is ready; on
 * WRONG and DONE `q` is wiped. A failing RNG also wipes it and reads as
 * WRONG. */
mnemonic_quiz_step_t mnemonic_quiz_answer(mnemonic_quiz_t *q, uint8_t slot);

void mnemonic_quiz_wipe(mnemonic_quiz_t *q);

#endif
