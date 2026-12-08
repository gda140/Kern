/* Backup check: order, choices and answers. */

#include "../mnemonic_quiz.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

static int tests_run = 0;
static int tests_failed = 0;

static void check(const char *name, bool ok) {
  tests_run++;
  if (!ok)
    tests_failed++;
  printf("Testing: %s... %s\n", name, ok ? "PASS" : "FAIL");
}

/* xorshift32: deterministic, good enough to exercise every branch. */
static uint32_t state = 0x12345678;
static bool fake_rng(uint8_t *buf, size_t len) {
  for (size_t i = 0; i < len; i++) {
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    buf[i] = (uint8_t)state;
  }
  return true;
}

static int fail_after = -1;
static bool failing_rng(uint8_t *buf, size_t len) {
  if (fail_after == 0)
    return false;
  if (fail_after > 0)
    fail_after--;
  return fake_rng(buf, len);
}

/* Always 0xFFFF: above every limit but n = 1, 2, 4, ... */
static bool high_rng(uint8_t *buf, size_t len) {
  memset(buf, 0xFF, len);
  return true;
}

static bool quiz_ok(const mnemonic_quiz_t *q) {
  uint16_t right = q->words[mnemonic_quiz_position(q)];
  if (q->answer >= MNEMONIC_QUIZ_CHOICES || q->choices[q->answer] != right)
    return false;
  for (int i = 0; i < MNEMONIC_QUIZ_CHOICES; i++) {
    if (q->choices[i] >= MNEMONIC_QUIZ_WORDLIST)
      return false;
    if (i != q->answer && q->choices[i] == right)
      return false;
    for (int k = 0; k < i; k++)
      if (q->choices[k] == q->choices[i])
        return false;
  }
  return true;
}

static void test_random_below(void) {
  uint16_t v = 0;
  bool in_range = true;
  int seen[6] = {0};
  for (int i = 0; i < 6000; i++) {
    in_range = in_range && mnemonic_quiz_random_below(fake_rng, 6, &v) && v < 6;
    if (v < 6)
      seen[v]++;
  }
  bool spread = true;
  for (int i = 0; i < 6; i++)
    spread = spread && seen[i] > 800 && seen[i] < 1200;
  check("random below 6 stays in range", in_range);
  check("random below 6 is spread", spread);
  check("random below gives up on a stuck RNG",
        !mnemonic_quiz_random_below(high_rng, 6, &v));
  check("random below 0 refused", !mnemonic_quiz_random_below(fake_rng, 0, &v));
}

static void run_full(size_t count) {
  uint16_t words[24];
  for (size_t i = 0; i < count; i++)
    words[i] = (uint16_t)((i * 97 + 5) % 2048);
  words[3] = words[1]; /* a repeated word */
  mnemonic_quiz_t q;
  char name[64];
  snprintf(name, sizeof(name), "%zu words start", count);
  check(name, mnemonic_quiz_start(&q, words, count, fake_rng));

  bool asked[24] = {false};
  bool all_ok = true;
  mnemonic_quiz_step_t r = MNEMONIC_QUIZ_NEXT;
  size_t steps = 0;
  while (r == MNEMONIC_QUIZ_NEXT) {
    all_ok = all_ok && quiz_ok(&q);
    uint8_t pos = mnemonic_quiz_position(&q);
    all_ok = all_ok && pos < count && !asked[pos];
    asked[pos] = true;
    r = mnemonic_quiz_answer(&q, q.answer);
    steps++;
  }
  snprintf(name, sizeof(name), "%zu words: every position once", count);
  check(name, r == MNEMONIC_QUIZ_DONE && steps == count && all_ok);
  snprintf(name, sizeof(name), "%zu words: wiped when done", count);
  check(name, q.count == 0 && q.choices[0] == 0);
}

static void test_order_random(void) {
  uint16_t words[12];
  for (int i = 0; i < 12; i++)
    words[i] = (uint16_t)(i + 100);
  mnemonic_quiz_t q;
  int in_place = 0;
  for (int t = 0; t < 50; t++) {
    if (!mnemonic_quiz_start(&q, words, 12, fake_rng))
      break;
    in_place += q.order[0] == 0;
  }
  check("first position varies", in_place < 25);
}

static void test_wrong(void) {
  uint16_t words[12];
  for (int i = 0; i < 12; i++)
    words[i] = (uint16_t)(i * 3);
  mnemonic_quiz_t q;
  mnemonic_quiz_start(&q, words, 12, fake_rng);
  uint8_t wrong = (uint8_t)((q.answer + 1) % MNEMONIC_QUIZ_CHOICES);
  check("wrong slot", mnemonic_quiz_answer(&q, wrong) == MNEMONIC_QUIZ_WRONG);
  check("wiped after wrong", q.count == 0);
  check("answer on a wiped quiz",
        mnemonic_quiz_answer(&q, 0) == MNEMONIC_QUIZ_WRONG);
  mnemonic_quiz_start(&q, words, 12, fake_rng);
  check("slot out of range",
        mnemonic_quiz_answer(&q, MNEMONIC_QUIZ_CHOICES) == MNEMONIC_QUIZ_WRONG);
}

static void test_bad_input(void) {
  uint16_t words[24] = {0};
  mnemonic_quiz_t q;
  check("11 words refused", !mnemonic_quiz_start(&q, words, 11, fake_rng));
  check("25 words refused", !mnemonic_quiz_start(&q, words, 25, fake_rng));
  words[2] = 2048;
  check("index 2048 refused", !mnemonic_quiz_start(&q, words, 12, fake_rng));
  words[2] = 0;
  fail_after = 3;
  check("RNG failure at start",
        !mnemonic_quiz_start(&q, words, 12, failing_rng) && q.count == 0);
  fail_after = -1;
  check("start works again", mnemonic_quiz_start(&q, words, 12, failing_rng));
  fail_after = 0;
  check("RNG failure mid-quiz reads as wrong",
        mnemonic_quiz_answer(&q, q.answer) == MNEMONIC_QUIZ_WRONG &&
            q.count == 0);
  fail_after = -1;
}

int main(void) {
  printf("=== mnemonic quiz tests ===\n\n");
  test_random_below();
  run_full(12);
  run_full(24);
  test_order_random();
  test_wrong();
  test_bad_input();
  printf("\nResults: %d passed, %d failed\n", tests_run - tests_failed,
         tests_failed);
  return tests_failed == 0 ? 0 : 1;
}
