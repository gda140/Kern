#include "mnemonic_quiz.h"

#include "../utils/secure_mem.h"

#include <string.h>

void mnemonic_quiz_wipe(mnemonic_quiz_t *q) {
  if (q)
    secure_memzero(q, sizeof(*q));
}

bool mnemonic_quiz_random_below(mnemonic_quiz_rng_t rng, uint16_t n,
                                uint16_t *out) {
  if (!rng || !out || n == 0)
    return false;
  /* The largest multiple of n that fits in 16 bits: draws at or above it
   * are thrown away so every value is equally likely. */
  uint32_t limit = 65536u - (65536u % n);
  for (int tries = 0; tries < 64; tries++) {
    uint8_t b[2];
    if (!rng(b, sizeof(b)))
      return false;
    uint32_t v = ((uint32_t)b[0] << 8) | b[1];
    secure_memzero(b, sizeof(b));
    if (v < limit) {
      *out = (uint16_t)(v % n);
      return true;
    }
  }
  return false;
}

static bool prepare(mnemonic_quiz_t *q) {
  uint16_t right = q->words[q->order[q->step]];
  uint16_t slot = 0;
  if (!mnemonic_quiz_random_below(q->rng, MNEMONIC_QUIZ_CHOICES, &slot))
    return false;
  q->answer = (uint8_t)slot;
  for (uint8_t i = 0; i < MNEMONIC_QUIZ_CHOICES; i++) {
    if (i == q->answer) {
      q->choices[i] = right;
      continue;
    }
    for (;;) {
      uint16_t w = 0;
      if (!mnemonic_quiz_random_below(q->rng, MNEMONIC_QUIZ_WORDLIST, &w))
        return false;
      bool taken = w == right;
      for (uint8_t k = 0; k < i && !taken; k++)
        taken = k != q->answer && q->choices[k] == w;
      if (!taken) {
        q->choices[i] = w;
        break;
      }
    }
  }
  return true;
}

bool mnemonic_quiz_start(mnemonic_quiz_t *q, const uint16_t *words,
                         size_t count, mnemonic_quiz_rng_t rng) {
  if (!q)
    return false;
  mnemonic_quiz_wipe(q);
  if (!words || !rng || count < 12 || count > MNEMONIC_QUIZ_MAX_WORDS ||
      count % 3 != 0)
    return false;
  for (size_t i = 0; i < count; i++) {
    if (words[i] >= MNEMONIC_QUIZ_WORDLIST)
      return false;
    q->words[i] = words[i];
    q->order[i] = (uint8_t)i;
  }
  q->count = (uint8_t)count;
  q->rng = rng;
  /* Fisher-Yates. */
  for (size_t i = count - 1; i > 0; i--) {
    uint16_t j = 0;
    if (!mnemonic_quiz_random_below(rng, (uint16_t)(i + 1), &j)) {
      mnemonic_quiz_wipe(q);
      return false;
    }
    uint8_t t = q->order[i];
    q->order[i] = q->order[j];
    q->order[j] = t;
  }
  if (!prepare(q)) {
    mnemonic_quiz_wipe(q);
    return false;
  }
  return true;
}

uint8_t mnemonic_quiz_position(const mnemonic_quiz_t *q) {
  return q && q->step < q->count ? q->order[q->step] : 0;
}

mnemonic_quiz_step_t mnemonic_quiz_answer(mnemonic_quiz_t *q, uint8_t slot) {
  if (!q || q->count == 0)
    return MNEMONIC_QUIZ_WRONG;
  /* Compare words, not slots: a decoy never equals the right word. */
  if (slot >= MNEMONIC_QUIZ_CHOICES ||
      q->choices[slot] != q->words[q->order[q->step]]) {
    mnemonic_quiz_wipe(q);
    return MNEMONIC_QUIZ_WRONG;
  }
  q->step++;
  if (q->step == q->count) {
    mnemonic_quiz_wipe(q);
    return MNEMONIC_QUIZ_DONE;
  }
  if (!prepare(q)) {
    mnemonic_quiz_wipe(q);
    return MNEMONIC_QUIZ_WRONG;
  }
  return MNEMONIC_QUIZ_NEXT;
}
