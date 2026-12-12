#!/usr/bin/env python3
"""Deterministic ML-KEM implicit-rejection harness (FIPS 203).

Stdlib only. Two layers:

1. NIST ACVP known-answer tests (kat_vectors/, FIPS203 revision):
   keyGen, encapsulation, decapsulation, and encapsulation/
   decapsulation key checks for ML-KEM-512/768/1024. Every case
   prints a full SHA-256 of its checked output (key-check cases:
of the checked input key).

2. Seeded specification cases per parameter set, derived from fixed
   SHAKE256 seeds (no randomness, no clock, no host data):
   key-generation determinism, valid encaps/decaps round-trip,
   implicit rejection under single-bit ciphertext corruption at
   several positions (FIPS 203 section 6.3, Alg 18: the returned
   key is Kbar = J(z || c), no error is signalled), repeated
   tampered-ciphertext determinism, distinct rejection keys for
   distinct corrupted ciphertexts, all-zero / all-ones ciphertexts,
   wrong-key decapsulation, malformed encapsulation-key /
   decapsulation-key / ciphertext lengths (section 7.1-7.3 input
   checks), the section 7.2 modulus check on a non-canonical
   encapsulation key, and the section 7.3 hash check on a tampered
   decapsulation key.

Every fixture prints its full 64-character SHA-256. Exit code is
non-zero if any check fails.
SPDX-License-Identifier: MIT
"""
import hashlib, json, sys
from pathlib import Path

import mlkem

HERE = Path(__file__).resolve().parent
FAIL = []
COUNT = [0]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def check(name, ok, detail=""):
    COUNT[0] += 1
    status = "PASS" if ok else "FAIL"
    print(f"case {COUNT[0]:04d} {status} {name} {detail}".rstrip())
    if not ok:
        FAIL.append(name)


def seed(label):
    return hashlib.shake_256(label.encode()).digest(32)


# ---------------------------------------------------------------- KAT
def load(name):
    p = HERE / "kat_vectors" / name
    data = p.read_bytes()
    print(f"kat file {name} sha256 {sha(data)} bytes {len(data)}")
    return json.loads(data)


def run_kat():
    kg_p = load("ML-KEM-keyGen-FIPS203_prompt.json")
    kg_e = load("ML-KEM-keyGen-FIPS203_expectedResults.json")
    ed_p = load("ML-KEM-encapDecap-FIPS203_prompt.json")
    ed_e = load("ML-KEM-encapDecap-FIPS203_expectedResults.json")
    print(f"kat source ACVP vsId {kg_p['vsId']} revision "
          f"{kg_p['revision']} algorithm {kg_p['algorithm']}")

    assert len(kg_p["testGroups"]) == len(kg_e["testGroups"]) == 3
    assert len(ed_p["testGroups"]) == len(ed_e["testGroups"]) == 12
    kat_counts = {"keygen": 0, "encaps": 0, "decaps": 0,
                  "ek-check": 0, "dk-check": 0}
    for gp, ge in zip(kg_p["testGroups"], kg_e["testGroups"]):
        assert len(gp["tests"]) == len(ge["tests"])
        ps = gp["parameterSet"]
        assert len(gp["tests"]) == len(ge["tests"])
        for tp, te in zip(gp["tests"], ge["tests"]):
            assert tp["tcId"] == te["tcId"]
            ek, dk = mlkem.keygen_internal(
                ps, bytes.fromhex(tp["d"]), bytes.fromhex(tp["z"]))
            ok = ek.hex() == te["ek"].lower() and dk.hex() == te["dk"].lower()
            assert tp["tcId"] == te["tcId"]
            kat_counts["keygen"] += 1
            check(f"kat keygen {ps} tc{tp['tcId']}", ok,
                  f"ek_sha256 {sha(ek)} dk_sha256 {sha(dk)}")

    for gp, ge in zip(ed_p["testGroups"], ed_e["testGroups"]):
        ps, ttype = gp["parameterSet"], gp["testType"]
        assert len(gp["tests"]) == len(ge["tests"])
        for tp, te in zip(gp["tests"], ge["tests"]):
            assert tp["tcId"] == te["tcId"]
            if "ek" in tp and "m" in tp:  # encapsulation AFT
                k, c = mlkem.encaps_internal(
                    ps, bytes.fromhex(tp["ek"]),
                    bytes.fromhex(tp["m"]))
                ok = k.hex() == te["k"].lower() and c.hex() == te["c"].lower()
                kat_counts["encaps"] += 1
                check(f"kat encaps {ps} tc{tp['tcId']}", ok,
                      f"k_sha256 {sha(k)} c_sha256 {sha(c)}")
            elif "dk" in tp and "c" in tp:  # decapsulation VAL
                k = mlkem.decaps_internal(
                    ps, bytes.fromhex(tp["dk"]),
                    bytes.fromhex(tp["c"]))
                kat_counts["decaps"] += 1
                check(f"kat decaps {ps} tc{tp['tcId']}",
                      k.hex() == te["k"].lower(), f"k_sha256 {sha(k)}")
            elif "ek" in tp:  # encapsulation-key check VAL
                got = mlkem.ek_valid(ps, bytes.fromhex(tp["ek"]))
                kat_counts["ek-check"] += 1
                check(f"kat ek-check {ps} tc{tp['tcId']}",
                      got == te["testPassed"],
                      f"valid {got} expected {te['testPassed']} "
                      f"ek_sha256 {sha(bytes.fromhex(tp['ek']))}")
            elif "dk" in tp:  # decapsulation-key check VAL
                got = mlkem.dk_valid(ps, bytes.fromhex(tp["dk"]))
                kat_counts["dk-check"] += 1
                check(f"kat dk-check {ps} tc{tp['tcId']}",
                      got == te["testPassed"],
                      f"valid {got} expected {te['testPassed']} "
                      f"dk_sha256 {sha(bytes.fromhex(tp['dk']))}")
            else:
                check(f"kat unknown {ps} tc{tp['tcId']}", False,
                      f"testType {ttype} keys {sorted(tp)}")


    assert kat_counts == {"keygen": 75, "encaps": 75, "decaps": 30,
                          "ek-check": 60 // 2, "dk-check": 60 // 2}, kat_counts
    print(f"kat counts {kat_counts} total {sum(kat_counts.values())}")


# ------------------------------------------------------- seeded cases
def raises(fn):
    try:
        fn()
    except ValueError:
        return True
    except Exception:
        return False
    return False


def run_seeded():
    for ps in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
        p = mlkem.PARAMS[ps]
        d, z, m = seed(f"{ps}/d"), seed(f"{ps}/z"), seed(f"{ps}/m")
        ek, dk = mlkem.keygen_internal(ps, d, z)
        ek2, dk2 = mlkem.keygen_internal(ps, d, z)
        check(f"seeded {ps} keygen determinism (Alg 16/19)",
              ek == ek2 and dk == dk2
              and len(ek) == p["ek_len"] and len(dk) == p["dk_len"],
              f"ek_sha256 {sha(ek)} dk_sha256 {sha(dk)}")

        k, c = mlkem.encaps(ps, ek, m)
        k_dec = mlkem.decaps(ps, dk, c)
        check(f"seeded {ps} valid round-trip (Alg 20/21)",
              k == k_dec and len(c) == p["ct_len"] and len(k) == 32,
              f"k_sha256 {sha(k)} c_sha256 {sha(c)}")
        k2, c2 = mlkem.encaps(ps, ek, m)
        check(f"seeded {ps} encaps determinism for fixed m",
              (k, c) == (k2, c2), f"c_sha256 {sha(c2)}")

        # Implicit rejection: single-bit flips across the ciphertext.
        positions = [0, 1, 7, len(c) // 3, len(c) // 2,
                     len(c) - 2, len(c) - 1]
        kbars = []
        for pos in positions:
            bad = bytearray(c)
            bad[pos] ^= 0x01
            bad = bytes(bad)
            try:
                kbar = mlkem.decaps(ps, dk, bad)
                no_error = True
            except Exception:
                kbar, no_error = b"", False
            expected = hashlib.shake_256(dk[-32:] + bad).digest(32)
            kbars.append(kbar)
            check(f"seeded {ps} implicit rejection bitflip@{pos} "
                  f"(Alg 18, Kbar=J(z||c), no explicit rejection signal)",
                  no_error and kbar == expected and kbar != k
                  and len(kbar) == 32,
                  f"bad_c_sha256 {sha(bad)} kbar_sha256 {sha(kbar)}")
            reps = [mlkem.decaps(ps, dk, bad) for _ in range(3)]
            check(f"seeded {ps} tampered determinism bitflip@{pos}",
                  reps == [kbar] * 3,
                  f"kbar_sha256 {sha(kbar)} repeats 3")
        check(f"seeded {ps} distinct corruptions give distinct Kbar",
              len(set(kbars)) == len(kbars),
              f"distinct {len(set(kbars))}/{len(kbars)} "
              f"kbars_sha256 {sha(b''.join(kbars))}")

        for label, bad in (("all-zero", bytes(p["ct_len"])),
                           ("all-ones", b"\xff" * p["ct_len"])):
            kbar = mlkem.decaps(ps, dk, bad)
            check(f"seeded {ps} implicit rejection {label} ciphertext",
                  kbar == hashlib.shake_256(dk[-32:] + bad).digest(32)
                  and kbar != k,
                  f"kbar_sha256 {sha(kbar)}")

        # Wrong decapsulation key: implicit rejection, deterministic.
        ek_w, dk_w = mlkem.keygen_internal(
            ps, seed(f"{ps}/d-wrong"), seed(f"{ps}/z-wrong"))
        kbar_w = mlkem.decaps(ps, dk_w, c)
        check(f"seeded {ps} wrong-key decapsulation is implicit "
              f"rejection",
              kbar_w != k
              and kbar_w == hashlib.shake_256(
                  dk_w[-32:] + c).digest(32)
              and kbar_w == mlkem.decaps(ps, dk_w, c),
              f"kbar_sha256 {sha(kbar_w)} ek_wrong_sha256 {sha(ek_w)}")

        # Malformed lengths (section 7.2 / 7.3 input checks).
        for label, bad_ek in (("empty", b""),
                              ("truncated", ek[:-1]),
                              ("oversized", ek + b"\x00")):
            check(f"seeded {ps} malformed ek length {label} rejected",
                  raises(lambda b=bad_ek: mlkem.encaps(ps, b, m)),
                  f"len {len(bad_ek)} expected {p['ek_len']} "
                  f"input_sha256 {sha(bad_ek)}")
        for label, bad_dk in (("empty", b""),
                              ("truncated", dk[:-1]),
                              ("oversized", dk + b"\x00")):
            check(f"seeded {ps} malformed dk length {label} rejected",
                  raises(lambda b=bad_dk: mlkem.decaps(ps, b, c)),
                  f"len {len(bad_dk)} expected {p['dk_len']} "
                  f"input_sha256 {sha(bad_dk)}")
        for label, bad_c in (("empty", b""),
                             ("truncated", c[:-1]),
                             ("oversized", c + b"\x00")):
            check(f"seeded {ps} malformed ct length {label} rejected",
                  raises(lambda b=bad_c: mlkem.decaps(ps, dk, b)),
                  f"len {len(bad_c)} expected {p['ct_len']} "
                  f"input_sha256 {sha(bad_c)}")

        # Section 7.2 modulus check: encode coefficient q=3329 in the
        # first polynomial; ByteDecode12 reduces mod q, so the
        # re-encoding differs and the key must be rejected.
        coeffs = mlkem.byte_decode(12, ek[:384])
        coeffs[0] = mlkem.Q  # non-canonical, >= q
        # byte_encode masks to 12 bits; 3329 < 4096 so it is stored
        # verbatim and decodes to 3329 mod 3329 = 0 on re-encode.
        bad_ek = mlkem.byte_encode(12, coeffs) + ek[384:]
        check(f"seeded {ps} non-canonical ek modulus check (7.2)",
              bad_ek != ek and not mlkem.ek_valid(ps, bad_ek)
              and raises(lambda: mlkem.encaps(ps, bad_ek, m)),
              f"bad_ek_sha256 {sha(bad_ek)}")

        # Section 7.3 hash check: flip one byte of the embedded ek
        # inside dk; H(ek) no longer matches the stored hash.
        bad_dk = bytearray(dk)
        bad_dk[384 * p["k"]] ^= 0x01
        bad_dk = bytes(bad_dk)
        check(f"seeded {ps} tampered dk hash check (7.3)",
              not mlkem.dk_valid(ps, bad_dk)
              and raises(lambda: mlkem.decaps(ps, bad_dk, c)),
              f"bad_dk_sha256 {sha(bad_dk)}")


def main():
    print("mlkem_harness: FIPS 203 ML-KEM-512/768/1024, "
          "ACVP KAT + seeded implicit-rejection cases")
    run_kat()
    run_seeded()
    assert COUNT[0] == 336, COUNT[0]
    print(f"mlkem_harness: cases {COUNT[0]} failures {len(FAIL)}")
    if FAIL:
        print("mlkem_harness: FAILED " + ", ".join(FAIL))
        return 1
    print("mlkem_harness: ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())

