/*
 *  Candidate generation for one dictionary word, shared by the serial and CUDA
 *  versions. Works on host and device (see MD5_HD in md5.cuh).
 *
 *  Mutation model (max 2 digits total, digits are '0'..'9'):
 *    base      : the word unchanged.
 *    insert 1  : one digit in an internal gap (between two letters).
 *    insert 2  : two digits in internal gaps; same gap => a 2-digit run.
 *    replace 1 : one letter replaced by a digit.
 *    replace 2 : two letters replaced by digits.
 *  "Between letters" means internal gaps only (never before the first or after
 *  the last letter), which is why a leading/trailing digit is never produced.
 *
 *  Note: the insert and replace families can produce the same string for some
 *  words; duplicates are NOT removed. They only cost a few extra hashes and do
 *  not affect correctness. Deduping would need per-word memory and is not worth
 *  it for this demo.
 */

#ifndef PASSWORDCRACKING_MUTATE_H
#define PASSWORDCRACKING_MUTATE_H
#include "md5.cuh"

#define MUTATE_MAX_WORD 31              // longest word in words_alpha.txt
#define MUTATE_MAX_CAND (MUTATE_MAX_WORD + 2)  // word + up to 2 inserted digits

// Number of candidates generated for a word of length L. Useful for the
// workload/speedup analysis and for an optional (word,mutation) flattening.
MD5_HD static inline unsigned long mutate_count(int L)
{
    unsigned long base = 1;
    unsigned long ins1 = (unsigned long)(L - 1) * 10;              // L>=2, else term is 0 via unsigned? no: guard
    unsigned long gaps2 = (unsigned long)(L - 1) * L / 2;          // ordered gap pairs g1<=g2 (0 when L<2)
    unsigned long ins2 = gaps2 * 100;
    unsigned long rep1 = (unsigned long)L * 10;
    unsigned long pairs2 = (unsigned long)L * (L - 1) / 2;         // position pairs p1<p2
    unsigned long rep2 = pairs2 * 100;
    if (L < 2) { ins1 = 0; ins2 = 0; }   // (L-1) underflows unsigned for L<1; L>=1 here, but keep insert terms 0
    return base + ins1 + ins2 + rep1 + rep2;
}

// Hash candidate and compare to the 16-byte target.
MD5_HD static inline int cand_matches(const unsigned char *cand, size_t len,
                                      const unsigned char target[16])
{
    unsigned char h[16];
    md5_hash(cand, len, h);
    for (int i = 0; i < 16; i++) if (h[i] != target[i]) return 0;
    return 1;
}

// Enumerate every candidate of one word and test it against target.
// On a match: writes the NUL-terminated plaintext into out and returns 1.
// out must hold at least MUTATE_MAX_CAND + 1 bytes.
MD5_HD static inline int try_word(const char *w, int L,
                                  const unsigned char target[16],
                                  char out[MUTATE_MAX_CAND + 1])
{
    unsigned char c[MUTATE_MAX_CAND];
    int len;

    // base
    for (int i = 0; i < L; i++) c[i] = (unsigned char)w[i];
    if (cand_matches(c, (size_t)L, target)) { for (int i = 0; i < L; i++) out[i] = w[i]; out[L] = 0; return 1; }

    // insert 1 digit at internal gap g (before letter g), g in 1..L-1
    for (int g = 1; g < L; g++)
        for (int d = 0; d < 10; d++) {
            len = 0;
            for (int i = 0; i < L; i++) { if (i == g) c[len++] = (unsigned char)('0' + d); c[len++] = (unsigned char)w[i]; }
            if (cand_matches(c, (size_t)len, target)) goto hit;
        }

    // insert 2 digits at gaps g1<=g2 (same gap => d1 then d2 as a run)
    for (int g1 = 1; g1 < L; g1++)
        for (int g2 = g1; g2 < L; g2++)
            for (int d1 = 0; d1 < 10; d1++)
                for (int d2 = 0; d2 < 10; d2++) {
                    len = 0;
                    for (int i = 0; i < L; i++) {
                        if (i == g1) c[len++] = (unsigned char)('0' + d1);
                        if (i == g2) c[len++] = (unsigned char)('0' + d2);
                        c[len++] = (unsigned char)w[i];
                    }
                    if (cand_matches(c, (size_t)len, target)) goto hit;
                }

    // replace 1 letter at position p with a digit (replace candidates have length L)
    for (int i = 0; i < L; i++) c[i] = (unsigned char)w[i];
    len = L;
    for (int p = 0; p < L; p++)
        for (int d = 0; d < 10; d++) {
            c[p] = (unsigned char)('0' + d);
            if (cand_matches(c, (size_t)L, target)) goto hit;
            c[p] = (unsigned char)w[p];   // restore
        }

    // replace 2 letters at positions p1<p2
    for (int p1 = 0; p1 < L; p1++)
        for (int p2 = p1 + 1; p2 < L; p2++)
            for (int d1 = 0; d1 < 10; d1++) {
                c[p1] = (unsigned char)('0' + d1);
                for (int d2 = 0; d2 < 10; d2++) {
                    c[p2] = (unsigned char)('0' + d2);
                    if (cand_matches(c, (size_t)L, target)) goto hit;
                }
                c[p1] = (unsigned char)w[p1];
                c[p2] = (unsigned char)w[p2];
            }

    return 0;

hit:
    for (int i = 0; i < len; i++) out[i] = (char)c[i];
    out[len] = 0;
    return 1;
}

#endif //PASSWORDCRACKING_MUTATE_H
