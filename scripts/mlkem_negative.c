/* mlkem_negative.c - ML-KEM (FIPS 203) implicit-rejection and
 * decapsulation-failure negative tests against liboqs, the candidate
 * integration library.
 *
 * Scope note: the pinned postfiatd tree contains no ML-KEM/Kyber code
 * (see docs/source-inventory.md), so these tests characterise the
 * candidate library that an integration would call, not code
 * currently in the daemon. liboqs upstream does not recommend itself
 * for production use; that caveat is carried into the findings.
 *
 * FIPS 203 decapsulation never signals failure for a well-formed-
 * length ciphertext: on re-encryption mismatch it returns a
 * pseudorandom shared secret derived from the secret rejection value
 * z (implicit rejection, Algorithm 18 ML-KEM.Decaps_internal /
 * Algorithm 21 ML-KEM.Decaps). The observable contract tested here:
 *   - valid ciphertext  -> decapsulated secret equals encapsulated
 *   - tampered / wrong-key / constant ciphertext -> status SUCCESS
 *     (no error oracle) AND secret diverges from the encapsulated
 *     secret AND the same tampered input decapsulates to the same
 *     rejection secret every time (deterministic rejection)
 *   - truncated / oversized inputs -> the liboqs C API takes no
 *     length arguments at all, so length validation is entirely the
 *     caller's job; a checked wrapper is exercised instead of
 *     calling the library out of bounds (which would be UB).
 *
 * Keys are freshly generated per trial, so shared-secret divergence
 * statistics are counts/rates over trials, not fixed values. No
 * secret material is printed; the derandomized repeatability check
 * prints only the first 16 hex chars of SHA-256(public key /
 * ciphertext / shared secret).
 *
 * Usage: mlkem_negative [scale]  scale=1 full run (default),
 *        scale>1 divides every trial count (smoke mode for CI).
 * Exit code 0 iff every assertion holds.
 * SPDX-License-Identifier: MIT
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <oqs/oqs.h>
#include <openssl/sha.h>

static size_t scale = 1;
static int failures = 0;
static void die(const char *w) { fprintf(stderr, "FATAL: %s\n", w); exit(1); }
static size_t trials(size_t full) { size_t n = full / scale; return n ? n : 1; }
static void check(int cond, const char *what)
{
    if (!cond) { printf("ASSERT_FAIL: %s\n", what); failures++; }
}
static size_t diff_bytes(const uint8_t *a, const uint8_t *b, size_t n)
{
    size_t i, d = 0;
    for (i = 0; i < n; i++) if (a[i] != b[i]) d++;
    return d;
}
static void hash_prefix(const uint8_t *buf, size_t n, char out[17])
{
    unsigned char h[SHA256_DIGEST_LENGTH];
    int i;
    SHA256(buf, n, h);
    for (i = 0; i < 8; i++) sprintf(out + 2 * i, "%02x", h[i]);
    out[16] = '\0';
}

/* Caller-side length gate: the integration pattern this pack
 * recommends. Returns 0 = rejected before touching the library,
 * 1 = decapsulated. Never calls OQS_KEM_decaps with a wrong length. */
static int decaps_checked(const OQS_KEM *kem, uint8_t *ss,
                          const uint8_t *ct, size_t ct_len,
                          const uint8_t *sk, size_t sk_len)
{
    if (ct_len != kem->length_ciphertext) return 0;
    if (sk_len != kem->length_secret_key) return 0;
    return OQS_KEM_decaps(kem, ss, ct, sk) == OQS_SUCCESS ? 1 : -1;
}

struct expect { const char *name; size_t pk, sk, ct, ss; };
static const struct expect EXPECTED[3] = {
    { "ML-KEM-512",  800, 1632,  768, 32 },
    { "ML-KEM-768", 1184, 2400, 1088, 32 },
    { "ML-KEM-1024", 1568, 3168, 1568, 32 },
};

static void run_set(const struct expect *e)
{
    OQS_KEM *kem = OQS_KEM_new(e->name);
    uint8_t *pk, *sk, *pk2, *sk2, *ct, *bad, *ss_enc, *ss_dec, *ss_dec2;
    size_t i, j, t;
    if (!kem) die("OQS_KEM_new failed");
    pk = malloc(kem->length_public_key); sk = malloc(kem->length_secret_key);
    pk2 = malloc(kem->length_public_key); sk2 = malloc(kem->length_secret_key);
    ct = malloc(kem->length_ciphertext); bad = malloc(kem->length_ciphertext);
    ss_enc = malloc(kem->length_shared_secret);
    ss_dec = malloc(kem->length_shared_secret);
    ss_dec2 = malloc(kem->length_shared_secret);
    if (!pk || !sk || !pk2 || !sk2 || !ct || !bad || !ss_enc || !ss_dec
        || !ss_dec2) die("malloc failed");

    printf("parameter_set: %s\n", e->name);
    printf("sizes_bytes: public_key=%zu secret_key=%zu ciphertext=%zu "
           "shared_secret_bytes=%zu\n", kem->length_public_key,
           kem->length_secret_key, kem->length_ciphertext,
           kem->length_shared_secret);
    check(kem->length_public_key == e->pk && kem->length_secret_key == e->sk
          && kem->length_ciphertext == e->ct
          && kem->length_shared_secret == e->ss,
          "sizes match FIPS 203 Table 3");
    printf("sizes_match_fips203_table3: %s\n",
           (kem->length_public_key == e->pk
            && kem->length_secret_key == e->sk
            && kem->length_ciphertext == e->ct
            && kem->length_shared_secret == e->ss) ? "YES" : "NO");

    /* 1. Valid baseline: fresh keypair + encaps/decaps per trial. */
    t = trials(200);
    {
        size_t agree = 0, status_ok = 0;
        for (i = 0; i < t; i++) {
            if (OQS_KEM_keypair(kem, pk, sk) != OQS_SUCCESS) die("keypair");
            if (OQS_KEM_encaps(kem, ct, ss_enc, pk) != OQS_SUCCESS)
                die("encaps");
            if (OQS_KEM_decaps(kem, ss_dec, ct, sk) == OQS_SUCCESS)
                status_ok++;
            if (memcmp(ss_enc, ss_dec, kem->length_shared_secret) == 0)
                agree++;
        }
        printf("valid_baseline: trials=%zu status_success=%zu agree=%zu\n",
               t, status_ok, agree);
        check(status_ok == t && agree == t, "valid baseline always agrees");
    }

    /* 2. Tampered ciphertext: 6 positions x 2 bit masks per trial.
     * Implicit rejection = SUCCESS status, divergent secret,
     * deterministic on repeat. */
    t = trials(100);
    {
        size_t pos[6], total = 0, status_ok = 0, diverged = 0, determ = 0;
        size_t diff_sum = 0, diff_min = 999, diff_max = 0;
        const uint8_t masks[2] = { 0x01, 0x80 };
        pos[0] = 0; pos[1] = 1;
        pos[2] = kem->length_ciphertext / 2 - 1;
        pos[3] = kem->length_ciphertext / 2;
        pos[4] = kem->length_ciphertext - 2;
        pos[5] = kem->length_ciphertext - 1;
        printf("tamper_positions_bytes: %zu %zu %zu %zu %zu %zu "
               "masks: 0x01 0x80\n", pos[0], pos[1], pos[2], pos[3],
               pos[4], pos[5]);
        for (i = 0; i < t; i++) {
            if (OQS_KEM_keypair(kem, pk, sk) != OQS_SUCCESS) die("keypair");
            if (OQS_KEM_encaps(kem, ct, ss_enc, pk) != OQS_SUCCESS)
                die("encaps");
            for (j = 0; j < 12; j++) {
                size_t d;
                memcpy(bad, ct, kem->length_ciphertext);
                bad[pos[j / 2]] ^= masks[j % 2];
                total++;
                if (OQS_KEM_decaps(kem, ss_dec, bad, sk) == OQS_SUCCESS)
                    status_ok++;
                d = diff_bytes(ss_enc, ss_dec, kem->length_shared_secret);
                if (d > 0) diverged++;
                diff_sum += d;
                if (d < diff_min) diff_min = d;
                if (d > diff_max) diff_max = d;
                if (OQS_KEM_decaps(kem, ss_dec2, bad, sk) != OQS_SUCCESS)
                    die("repeat decaps status");
                if (memcmp(ss_dec, ss_dec2,
                           kem->length_shared_secret) == 0) determ++;
            }
        }
        printf("tampered_ciphertext: trials=%zu status_success=%zu "
               "diverged=%zu deterministic_repeat=%zu\n",
               total, status_ok, diverged, determ);
        printf("tampered_secret_diff_bytes: mean=%.3f min=%zu max=%zu "
               "of=%zu\n", (double)diff_sum / (double)total, diff_min,
               diff_max, kem->length_shared_secret);
        check(status_ok == total, "tamper: no error oracle (all SUCCESS)");
        check(diverged == total, "tamper: secret always diverges");
        check(determ == total, "tamper: rejection is deterministic");
    }

    /* 3. Wrong key: decapsulate under an unrelated secret key. */
    t = trials(100);
    {
        size_t status_ok = 0, diverged = 0, determ = 0;
        for (i = 0; i < t; i++) {
            if (OQS_KEM_keypair(kem, pk, sk) != OQS_SUCCESS) die("keypair");
            if (OQS_KEM_keypair(kem, pk2, sk2) != OQS_SUCCESS) die("keypair2");
            if (OQS_KEM_encaps(kem, ct, ss_enc, pk) != OQS_SUCCESS)
                die("encaps");
            if (OQS_KEM_decaps(kem, ss_dec, ct, sk2) == OQS_SUCCESS)
                status_ok++;
            if (memcmp(ss_enc, ss_dec, kem->length_shared_secret) != 0)
                diverged++;
            if (OQS_KEM_decaps(kem, ss_dec2, ct, sk2) != OQS_SUCCESS)
                die("repeat decaps status");
            if (memcmp(ss_dec, ss_dec2, kem->length_shared_secret) == 0)
                determ++;
        }
        printf("wrong_key: trials=%zu status_success=%zu diverged=%zu "
               "deterministic_repeat=%zu\n", t, status_ok, diverged, determ);
        check(status_ok == t && diverged == t && determ == t,
              "wrong key: implicit rejection, deterministic");
    }

    /* 4. Constant ciphertexts (all-zero, all-0xff). */
    t = trials(50);
    {
        size_t total = 0, status_ok = 0, diverged = 0, determ = 0;
        const uint8_t fill[2] = { 0x00, 0xff };
        for (i = 0; i < t; i++) {
            if (OQS_KEM_keypair(kem, pk, sk) != OQS_SUCCESS) die("keypair");
            if (OQS_KEM_encaps(kem, ct, ss_enc, pk) != OQS_SUCCESS)
                die("encaps");
            for (j = 0; j < 2; j++) {
                memset(bad, fill[j], kem->length_ciphertext);
                total++;
                if (OQS_KEM_decaps(kem, ss_dec, bad, sk) == OQS_SUCCESS)
                    status_ok++;
                if (memcmp(ss_enc, ss_dec,
                           kem->length_shared_secret) != 0) diverged++;
                if (OQS_KEM_decaps(kem, ss_dec2, bad, sk) != OQS_SUCCESS)
                    die("repeat decaps status");
                if (memcmp(ss_dec, ss_dec2,
                           kem->length_shared_secret) == 0) determ++;
            }
        }
        printf("constant_ciphertext: trials=%zu status_success=%zu "
               "diverged=%zu deterministic_repeat=%zu\n",
               total, status_ok, diverged, determ);
        check(status_ok == total && diverged == total && determ == total,
              "constant ct: implicit rejection, deterministic");
    }

    /* 5. Tampered secret key, one flipped byte per FIPS 203
     * decapsulation-key component. dk layout (FIPS 203 sec. 7.3):
     * dk_PKE || ek || H(ek) (32 B) || z (32 B). Positions: 0 =
     * dk_PKE, len/2 = ek, len-33 = last byte of H(ek), len-1 =
     * last byte of z. Expected contract, asserted per component:
     *   dk_PKE tamper -> SUCCESS + divergent (implicit rejection)
     *   ek / H(ek) tamper -> ERROR (decapsulation-key hash check,
     *     FIPS 203 sec. 7.3 input check) - the one place an error
     *     IS signalled, and it is about the key, not the ciphertext
     *   z tamper -> SUCCESS + agrees on a valid ciphertext (z is
     *     only consumed on rejection); with a tampered ciphertext
     *     the rejection secret must change with z. */
    t = trials(50);
    {
        size_t pos[4], succ[4] = {0,0,0,0}, divg[4] = {0,0,0,0};
        size_t z_rej_diff = 0;
        uint8_t *badsk = malloc(kem->length_secret_key);
        const char *comp[4] = { "dk_pke", "ek", "h_ek", "z" };
        if (!badsk) die("malloc failed");
        pos[0] = 0; pos[1] = kem->length_secret_key / 2;
        pos[2] = kem->length_secret_key - 33;
        pos[3] = kem->length_secret_key - 1;
        for (i = 0; i < t; i++) {
            if (OQS_KEM_keypair(kem, pk, sk) != OQS_SUCCESS) die("keypair");
            if (OQS_KEM_encaps(kem, ct, ss_enc, pk) != OQS_SUCCESS)
                die("encaps");
            for (j = 0; j < 4; j++) {
                memcpy(badsk, sk, kem->length_secret_key);
                badsk[pos[j]] ^= 0x01;
                memset(ss_dec, 0, kem->length_shared_secret);
                if (OQS_KEM_decaps(kem, ss_dec, ct, badsk) == OQS_SUCCESS)
                    succ[j]++;
                if (memcmp(ss_enc, ss_dec,
                           kem->length_shared_secret) != 0) divg[j]++;
            }
            /* z sensitivity of the rejection secret itself. */
            memcpy(bad, ct, kem->length_ciphertext);
            bad[0] ^= 0x01;
            memcpy(badsk, sk, kem->length_secret_key);
            badsk[kem->length_secret_key - 1] ^= 0x01;
            if (OQS_KEM_decaps(kem, ss_dec, bad, sk) != OQS_SUCCESS)
                die("rejection decaps");
            if (OQS_KEM_decaps(kem, ss_dec2, bad, badsk) != OQS_SUCCESS)
                die("rejection decaps z-tampered");
            if (memcmp(ss_dec, ss_dec2, kem->length_shared_secret) != 0)
                z_rej_diff++;
        }
        for (j = 0; j < 4; j++)
            printf("tampered_secret_key_%s: position_byte=%zu trials=%zu "
                   "status_success=%zu diverged=%zu\n",
                   comp[j], pos[j], t, succ[j], divg[j]);
        printf("z_tamper_changes_rejection_value: trials=%zu "
               "changed=%zu\n", t, z_rej_diff);
        check(succ[0] == t && divg[0] == t,
              "dk_PKE tamper: implicit rejection");
        check(succ[1] == 0 && succ[2] == 0,
              "ek/H(ek) tamper: key hash check signals error");
        check(succ[3] == t && divg[3] == 0,
              "z tamper: valid ciphertext still agrees");
        check(z_rej_diff == t, "z tamper changes rejection secret");
        free(badsk);
    }

    /* 6. Truncated / oversized inputs via the checked wrapper.
     * Lengths: 0, 1, len-1, len+1, 2*len for ciphertext and for
     * secret key; exact length must pass through and agree. */
    {
        size_t ctl[5], skl[5], rejected = 0, cases = 0;
        int exact;
        if (OQS_KEM_keypair(kem, pk, sk) != OQS_SUCCESS) die("keypair");
        if (OQS_KEM_encaps(kem, ct, ss_enc, pk) != OQS_SUCCESS) die("encaps");
        ctl[0] = 0; ctl[1] = 1; ctl[2] = kem->length_ciphertext - 1;
        ctl[3] = kem->length_ciphertext + 1;
        ctl[4] = 2 * kem->length_ciphertext;
        skl[0] = 0; skl[1] = 1; skl[2] = kem->length_secret_key - 1;
        skl[3] = kem->length_secret_key + 1;
        skl[4] = 2 * kem->length_secret_key;
        for (j = 0; j < 5; j++) {
            cases++;
            if (decaps_checked(kem, ss_dec, ct, ctl[j], sk,
                               kem->length_secret_key) == 0) rejected++;
            cases++;
            if (decaps_checked(kem, ss_dec, ct, kem->length_ciphertext,
                               sk, skl[j]) == 0) rejected++;
        }
        exact = decaps_checked(kem, ss_dec, ct, kem->length_ciphertext,
                               sk, kem->length_secret_key);
        printf("length_gate: cases=%zu rejected_before_library=%zu "
               "exact_length_accepted=%s exact_length_agrees=%s\n",
               cases, rejected, exact == 1 ? "YES" : "NO",
               (exact == 1 && memcmp(ss_enc, ss_dec,
                kem->length_shared_secret) == 0) ? "YES" : "NO");
        check(rejected == cases, "length gate rejects every wrong length");
        check(exact == 1 && memcmp(ss_enc, ss_dec,
              kem->length_shared_secret) == 0, "length gate passes exact");
    }

    /* 7. Derandomized repeatability (fixed seeds): same seed twice
     * must give identical pk/ct/ss; decaps agrees. Hash prefixes
     * only - no secret material printed. */
    {
        uint8_t *kseed = malloc(kem->length_keypair_seed);
        uint8_t *eseed = malloc(kem->length_encaps_seed);
        uint8_t *pk_b = malloc(kem->length_public_key);
        uint8_t *sk_b = malloc(kem->length_secret_key);
        uint8_t *ct_b = malloc(kem->length_ciphertext);
        uint8_t *ss_b = malloc(kem->length_shared_secret);
        char hpk[17], hct[17], hss[17];
        if (!kseed || !eseed || !pk_b || !sk_b || !ct_b || !ss_b)
            die("malloc failed");
        for (i = 0; i < kem->length_keypair_seed; i++)
            kseed[i] = (uint8_t)(0xA5 ^ (i * 31));
        for (i = 0; i < kem->length_encaps_seed; i++)
            eseed[i] = (uint8_t)(0x3C ^ (i * 17));
        if (OQS_KEM_keypair_derand(kem, pk, sk, kseed) != OQS_SUCCESS)
            die("keypair_derand");
        if (OQS_KEM_keypair_derand(kem, pk_b, sk_b, kseed) != OQS_SUCCESS)
            die("keypair_derand 2");
        if (OQS_KEM_encaps_derand(kem, ct, ss_enc, pk, eseed)
                != OQS_SUCCESS) die("encaps_derand");
        if (OQS_KEM_encaps_derand(kem, ct_b, ss_b, pk_b, eseed)
                != OQS_SUCCESS) die("encaps_derand 2");
        if (OQS_KEM_decaps(kem, ss_dec, ct, sk) != OQS_SUCCESS)
            die("decaps derand");
        hash_prefix(pk, kem->length_public_key, hpk);
        hash_prefix(ct, kem->length_ciphertext, hct);
        hash_prefix(ss_enc, kem->length_shared_secret, hss);
        printf("derand_repeatable: keypair_seed_bytes=%zu "
               "encaps_seed_bytes=%zu pk_sha256_prefix=%s "
               "ct_sha256_prefix=%s ss_sha256_prefix=%s\n",
               kem->length_keypair_seed, kem->length_encaps_seed,
               hpk, hct, hss);
        printf("derand_identical: pk=%s ct=%s ss=%s decaps_agrees=%s\n",
               memcmp(pk, pk_b, kem->length_public_key) == 0 ? "YES" : "NO",
               memcmp(ct, ct_b, kem->length_ciphertext) == 0 ? "YES" : "NO",
               memcmp(ss_enc, ss_b, kem->length_shared_secret) == 0
                   ? "YES" : "NO",
               memcmp(ss_enc, ss_dec, kem->length_shared_secret) == 0
                   ? "YES" : "NO");
        check(memcmp(pk, pk_b, kem->length_public_key) == 0
              && memcmp(ct, ct_b, kem->length_ciphertext) == 0
              && memcmp(ss_enc, ss_b, kem->length_shared_secret) == 0
              && memcmp(ss_enc, ss_dec, kem->length_shared_secret) == 0,
              "derandomized keypair/encaps repeatable and agrees");
        free(kseed); free(eseed); free(pk_b); free(sk_b); free(ct_b);
        free(ss_b);
    }

    printf("set_verdict: %s\n", failures == 0 ? "OK" : "FAIL");
    free(pk); free(sk); free(pk2); free(sk2); free(ct); free(bad);
    free(ss_enc); free(ss_dec); free(ss_dec2);
    OQS_KEM_free(kem);
}

int main(int argc, char **argv)
{
    int i;
    if (argc > 1) scale = (size_t)atol(argv[1]);
    if (scale == 0) scale = 1;
    printf("liboqs_version: %s\n", OQS_version());
    printf("scale: %zu\n", scale);
    OQS_init();
    for (i = 0; i < 3; i++) run_set(&EXPECTED[i]);
    printf("ALL_CHECKS: %s\n", failures == 0 ? "OK" : "FAIL");
    return failures == 0 ? 0 : 1;
}
