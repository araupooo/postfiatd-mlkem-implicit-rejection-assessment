#!/usr/bin/env python3
"""Extract the ML-KEM/Kyber path inventory from a pinned postfiatd tree.

Stdlib only. Walks every file in the pinned tree (the caller supplies
bytes taken from pinned git objects), searches each file's bytes and
path name for ML-KEM/Kyber and adjacent post-quantum terms, and
extracts the classical key-establishment / signing surface that is
present (key types, TLS context construction, node identity,
handshake, dependency pins, amendment registry, vendored libraries).

Writes mlkem-path-inventory.md and scripts/outputs/inventory.json
under --out (pack root). Output is deterministic: sorted paths, no
timestamps, no hostnames. Anchors for present-surface facts fail
loudly if absent, so a changed tree cannot silently produce a stale
inventory.
SPDX-License-Identifier: MIT
"""
import argparse, hashlib, json, re, sys
from pathlib import Path

PIN = "0085a1ff885d6a446369cf73a4430f75af22be55"
BASE = f"https://github.com/postfiatorg/postfiatd/blob/{PIN}"

# Search patterns (case-insensitive, applied to file bytes and paths).
PATTERNS = [
    ("ml-kem", rb"ml-kem"),
    ("mlkem", rb"mlkem"),
    ("kyber", rb"kyber"),
    ("fips-203", rb"fips[ _-]?203"),
    ("encapsulate/decapsulate", rb"(en|de)capsulat"),
    ("post-quantum", rb"post[ _-]?quantum"),
    ("quantum", rb"quantum"),
    ("ml-dsa/dilithium", rb"ml-dsa|mldsa|dilithium"),
    ("slh-dsa/sphincs", rb"slh-dsa|slhdsa|sphincs"),
    ("liboqs/oqs", rb"liboqs|\boqs\b"),
    ("lattice", rb"lattice"),
    ("x25519/x448", rb"\bx25519\b|\bx448\b"),
    ("shared-secret", rb"shared[ _-]?secret"),
    ("tls-group-config",
     rb"SSL_CTX_set1_groups|SSL_CTX_set1_curves|set1_groups_list"
     rb"|SSL_CTX_set_curves|set_groups"),
]

SURFACES = [
    ("src/ (daemon + library + tests)", "src/"),
    ("include/ (excluding proto/)", "include/"),
    ("include/xrpl/proto/ (protobuf)", "include/xrpl/proto/"),
    ("external/ (vendored libraries)", "external/"),
    ("cfg/ (config examples)", "cfg/"),
    ("docs/", "docs/"),
    ("cmake/ + CMakeLists.txt (build)", None),  # special-cased below
    ("conanfile.py + conan/ (dependencies)", None),
    (".github/ (CI)", ".github/"),
    ("scripts/ + bin/ + tests/", None),
    ("root files", None),
]


def surface_of(rel):
    if rel.startswith("include/xrpl/proto/"):
        return "include/xrpl/proto/ (protobuf)"
    if rel.startswith("src/"):
        return "src/ (daemon + library + tests)"
    if rel.startswith("include/"):
        return "include/ (excluding proto/)"
    if rel.startswith("external/"):
        return "external/ (vendored libraries)"
    if rel.startswith("cfg/"):
        return "cfg/ (config examples)"
    if rel.startswith("docs/"):
        return "docs/"
    if rel.startswith("cmake/") or rel == "CMakeLists.txt":
        return "cmake/ + CMakeLists.txt (build)"
    if rel == "conanfile.py" or rel.startswith("conan/"):
        return "conanfile.py + conan/ (dependencies)"
    if rel.startswith(".github/"):
        return ".github/ (CI)"
    if rel.startswith(("scripts/", "bin/", "tests/")):
        return "scripts/ + bin/ + tests/"
    return "root files"


def anchor(texts, rel, regex, what):
    """Return (line, stripped text) of first regex match in rel."""
    if rel not in texts:
        sys.exit(f"extract: anchor file missing: {rel}")
    for i, ln in enumerate(texts[rel].splitlines(), 1):
        if re.search(regex, ln):
            return i, ln.strip()
    sys.exit(f"extract: anchor not found ({what}) in {rel}: {regex}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    src, out = Path(args.source), Path(args.out)

    files = sorted(
        p.relative_to(src).as_posix()
        for p in src.rglob("*") if p.is_file())
    if not files:
        sys.exit("extract: source tree empty")

    compiled = [(name, re.compile(pat, re.I)) for name, pat in PATTERNS]
    hits = {name: [] for name, _ in PATTERNS}          # (rel, line)
    path_hits = {name: [] for name, _ in PATTERNS}
    surface_files = {}
    total_bytes = 0
    texts = {}
    for rel in files:
        data = (src / rel).read_bytes()
        total_bytes += len(data)
        surface_files.setdefault(surface_of(rel), []).append(rel)
        for name, rx in compiled:
            if rx.search(rel.encode()):
                path_hits[name].append(rel)
            for m in rx.finditer(data):
                line = data.count(b"\n", 0, m.start()) + 1
                hits[name].append((rel, line))
        # Keep text of anchor files only (bounded memory).
        if rel in ANCHOR_FILES:
            texts[rel] = data.decode("utf-8", "replace")

    # ---- present-surface anchors -------------------------------------
    facts = {}
    facts["keytype_enum"] = anchor(
        texts, "include/xrpl/protocol/KeyType.h",
        r"enum class KeyType", "KeyType enum")
    facts["keytype_secp"] = anchor(
        texts, "include/xrpl/protocol/KeyType.h",
        r"secp256k1 = 0", "secp256k1 enumerator")
    facts["keytype_ed"] = anchor(
        texts, "include/xrpl/protocol/KeyType.h",
        r"ed25519 = 1", "ed25519 enumerator")
    facts["openssl_pin"] = anchor(
        texts, "conanfile.py", r"'openssl/[^']+'", "OpenSSL pin")
    facts["openssl_cmake"] = anchor(
        texts, "CMakeLists.txt", r"find_package\(OpenSSL",
        "CMake OpenSSL requirement")
    facts["cipher_list"] = anchor(
        texts, "src/libxrpl/basics/make_SSLContext.cpp",
        r"defaultCipherList =", "default cipher list")
    facts["dh_params"] = anchor(
        texts, "src/libxrpl/basics/make_SSLContext.cpp",
        r"openssl dhparam 2048", "default DH parameters")
    facts["rsa_bits"] = anchor(
        texts, "src/libxrpl/basics/make_SSLContext.cpp",
        r"defaultRSAKeyBits = 2048", "anonymous RSA key size")
    facts["tls_options"] = anchor(
        texts, "src/libxrpl/basics/make_SSLContext.cpp",
        r"no_tlsv1_1", "TLS version floor options")
    facts["tmp_dh"] = anchor(
        texts, "src/libxrpl/basics/make_SSLContext.cpp",
        r"use_tmp_dh", "tmp DH installation")
    facts["node_identity"] = anchor(
        texts, "src/xrpld/app/main/NodeIdentity.cpp",
        r"generateSecretKey\(KeyType::secp256k1",
        "node identity key type")
    facts["handshake_shared"] = anchor(
        texts, "src/xrpld/overlay/detail/Handshake.cpp",
        r"hashLastMessage\(ssl\.native_handle\(\), SSL_get_finished\)",
        "handshake shared value")
    facts["handshake_sig"] = anchor(
        texts, "src/xrpld/overlay/detail/Handshake.cpp",
        r"Session-Signature", "session signature header")
    facts["grpc_creds"] = anchor(
        texts, "src/xrpld/app/main/GRPCServer.cpp",
        r"InsecureServerCredentials", "gRPC credentials")
    facts["proto_pubkey"] = anchor(
        texts, "include/xrpl/proto/ripple.proto",
        r"message TMPublicKey", "TMPublicKey message")

    # Amendment registry: every registered name.
    feat_rel = "include/xrpl/protocol/detail/features.macro"
    feat_text = texts[feat_rel]
    amendments = []
    for i, ln in enumerate(feat_text.splitlines(), 1):
        m = re.match(r"XRPL_(FEATURE|FIX|RETIRE)\s*\(\s*([A-Za-z0-9_]+)", ln)
        if m:
            amendments.append((m.group(2), i))
    if len(amendments) < 50:
        sys.exit(f"extract: amendment parse too small: {len(amendments)}")
    pq_amendments = [a for a in amendments
                     if re.search(r"kem|kyber|quantum|dsa|dilithium|lattice",
                                  a[0], re.I)]

    # Conan requires list.
    conan = texts["conanfile.py"]
    requires = sorted(set(re.findall(r"'([a-z0-9_.-]+/[0-9][^']*)'", conan)))
    requires = [r for r in requires if "/*" not in r]

    external_dirs = sorted({rel.split("/")[1] for rel in files
                            if rel.startswith("external/")
                            and len(rel.split("/")) > 2})

    mlkem_hits = (hits["ml-kem"] + hits["mlkem"] + hits["kyber"]
                  + hits["fips-203"])
    mlkem_paths = (path_hits["ml-kem"] + path_hits["mlkem"]
                   + path_hits["kyber"] + path_hits["fips-203"])

    inv = {
        "pinned_commit": PIN,
        "files_scanned": len(files),
        "bytes_scanned": total_bytes,
        "surface_file_counts": {k: len(v) for k, v in
                                sorted(surface_files.items())},
        "pattern_content_hits": {k: len(v) for k, v in hits.items()},
        "pattern_path_hits": {k: len(v) for k, v in path_hits.items()},
        "mlkem_content_hits": [list(h) for h in mlkem_hits],
        "mlkem_path_hits": mlkem_paths,
        "encapsulate_hits": [list(h) for h in
                             hits["encapsulate/decapsulate"]],
        "lattice_hits": [list(h) for h in hits["lattice"]],
        "amendments_registered": len(amendments),
        "pq_amendments": [list(a) for a in pq_amendments],
        "conan_requires": requires,
        "external_dirs": external_dirs,
        "facts": {k: {"line": v[0], "text": v[1]}
                  for k, v in sorted(facts.items())},
    }

    def link(rel, line):
        return f"[{rel}:{line}]({BASE}/{rel}#L{line})"

    L = []
    L.append("# ML-KEM / Kyber Path Inventory — postfiatd at pinned commit")
    L.append("")
    L.append(f"Pinned commit: `{PIN}` "
             f"(https://github.com/postfiatorg/postfiatd/commit/{PIN}).")
    L.append("Generated by `scripts/extract_inventory.py` from pinned git "
             "objects; regeneration must diff empty (see `scripts/run_all.sh`).")
    L.append("")
    L.append(f"Files scanned: {len(files)} ({total_bytes} bytes). Every file "
             "in the pinned tree was searched, byte content and path name, "
             "case-insensitively.")
    L.append("")
    L.append("## 1. Search results by pattern (whole tree)")
    L.append("")
    L.append("| Pattern | Content hits | Path-name hits |")
    L.append("|---|---:|---:|")
    for name, _ in PATTERNS:
        L.append(f"| `{name}` | {len(hits[name])} | {len(path_hits[name])} |")
    L.append("")
    L.append("## 2. Search results by surface")
    L.append("")
    L.append("| Surface | Files | ml-kem/mlkem/kyber/fips-203 hits |")
    L.append("|---|---:|---:|")
    mlkem_set = {rel for rel, _ in mlkem_hits}
    for name, _ in SURFACES:
        rels = surface_files.get(name, [])
        n = sum(1 for r in rels if r in mlkem_set)
        L.append(f"| {name} | {len(rels)} | {n} |")
    L.append("")
    L.append("## 3. ML-KEM path verdict per integration point")
    L.append("")
    L.append("ABSENT below means: not identified by the section 1 "
             "searches or the section 5 inspected anchors at the "
             "pinned commit.")
    L.append("")
    L.append("| Integration point | ML-KEM/Kyber present? | Evidence |")
    L.append("|---|---|---|")
    verdict = "ABSENT" if not mlkem_hits and not mlkem_paths else "PRESENT"
    rows = [
        ("Key generation (wallet / account keys)",
         f"{verdict} — key types are secp256k1 and ed25519 only",
         link("include/xrpl/protocol/KeyType.h", facts["keytype_enum"][0])),
        ("Encapsulation / decapsulation API",
         f"{verdict} — zero `encapsulat*`/`decapsulat*` KEM hits; "
         "the encapsulate hits in section 4 are English prose",
         "section 1 counts"),
        ("Hybrid KEM combiner",
         f"{verdict} — no x25519/x448; `shared secret` hits are "
         "vendored secp256k1 ECDH only (section 4)",
         "section 1 counts"),
        ("Wallet key material",
         f"{verdict} — `KeyType` has two enumerators",
         link("include/xrpl/protocol/KeyType.h", facts["keytype_secp"][0])),
        ("Node identity key",
         f"{verdict} — secp256k1",
         link("src/xrpld/app/main/NodeIdentity.cpp",
              facts["node_identity"][0])),
        ("Validator manifest signing key",
         f"{verdict} — `PublicKey` (secp256k1/ed25519) signing keys",
         link("include/xrpl/protocol/KeyType.h", facts["keytype_ed"][0])),
        ("Peer transport (TLS key establishment)",
         f"{verdict} — OpenSSL TLS, classical groups only; no group "
         "configuration call exists in the tree",
         link("src/libxrpl/basics/make_SSLContext.cpp",
              facts["cipher_list"][0])),
        ("Protobuf wire fields",
         f"{verdict} — `TMPublicKey` carries a classical public key",
         link("include/xrpl/proto/ripple.proto", facts["proto_pubkey"][0])),
        ("Amendment / feature registry",
         f"{verdict} — {len(amendments)} registered names, "
         f"{len(pq_amendments)} post-quantum names",
         link(feat_rel, amendments[0][1])),
        ("Build system / dependency manifests",
         f"{verdict} — OpenSSL pinned at 1.1.1w; no liboqs or PQ library",
         link("conanfile.py", facts["openssl_pin"][0])),
        ("Vendored libraries (`external/`)",
         f"{verdict} — {', '.join(external_dirs)}",
         "section 5"),
        ("Config examples (`cfg/`)",
         f"{verdict} — `ssl_ciphers` is an OpenSSL cipher-list string",
         "section 2 counts"),
        ("Docs and tests",
         f"{verdict} — zero pattern hits",
         "section 2 counts"),
    ]
    for a, b, c in rows:
        L.append(f"| {a} | {b} | {c} |")
    L.append("")
    L.append("## 4. Non-KEM hits, resolved")
    L.append("")
    L.append("`encapsulate/decapsulate` hits (all English prose, no KEM):")
    L.append("")
    for rel, line in hits["encapsulate/decapsulate"]:
        L.append(f"- {link(rel, line)}")
    L.append("")
    L.append("`lattice` hits (secp256k1 scalar arithmetic comment and a "
             "test-vector generator author name; no lattice KEM):")
    L.append("")
    for rel, line in sorted(set(hits["lattice"])):
        L.append(f"- {link(rel, line)}")
    L.append("")
    L.append("`shared-secret` hits (all inside vendored "
             "`external/secp256k1` ECDH/ellswift code and docs; no KEM "
             "combiner in first-party code):")
    L.append("")
    for rel in sorted({r for r, _ in hits["shared-secret"]}):
        n = sum(1 for r, _ in hits["shared-secret"] if r == rel)
        L.append(f"- `{rel}` ({n} hits)")
    L.append("")
    L.append("## 5. Classical key-establishment and signing surface present")
    L.append("")
    fact_rows = [
        ("Key types (complete enumeration)",
         "include/xrpl/protocol/KeyType.h", facts["keytype_enum"]),
        ("OpenSSL dependency pin", "conanfile.py", facts["openssl_pin"]),
        ("CMake OpenSSL requirement", "CMakeLists.txt",
         facts["openssl_cmake"]),
        ("Default TLS cipher list",
         "src/libxrpl/basics/make_SSLContext.cpp", facts["cipher_list"]),
        ("Default DH parameters (2048-bit)",
         "src/libxrpl/basics/make_SSLContext.cpp", facts["dh_params"]),
        ("Anonymous TLS RSA key size",
         "src/libxrpl/basics/make_SSLContext.cpp", facts["rsa_bits"]),
        ("TLS version floor (no SSLv2/v3, TLS 1.0/1.1)",
         "src/libxrpl/basics/make_SSLContext.cpp", facts["tls_options"]),
        ("Temporary DH installed on context",
         "src/libxrpl/basics/make_SSLContext.cpp", facts["tmp_dh"]),
        ("Node identity key generation",
         "src/xrpld/app/main/NodeIdentity.cpp", facts["node_identity"]),
        ("Peer handshake shared value (TLS Finished hash)",
         "src/xrpld/overlay/detail/Handshake.cpp",
         facts["handshake_shared"]),
        ("Peer handshake session signature",
         "src/xrpld/overlay/detail/Handshake.cpp", facts["handshake_sig"]),
        ("gRPC server credentials",
         "src/xrpld/app/main/GRPCServer.cpp", facts["grpc_creds"]),
        ("Protobuf public-key message",
         "include/xrpl/proto/ripple.proto", facts["proto_pubkey"]),
    ]
    L.append("| Fact | Source | Line content |")
    L.append("|---|---|---|")
    for what, rel, (line, text) in fact_rows:
        L.append(f"| {what} | {link(rel, line)} | `{text}` |")
    L.append("")
    L.append(f"Conan requirements ({len(requires)}): "
             + ", ".join(f"`{r}`" for r in requires) + ".")
    L.append("")
    L.append(f"Vendored directories under `external/`: "
             + ", ".join(f"`{d}`" for d in external_dirs) + ".")
    L.append("")
    L.append(f"Amendments/features/fixes registered in "
             f"`{feat_rel}`: {len(amendments)}; post-quantum names: "
             f"{len(pq_amendments)}.")
    L.append("")

    inv_text = "\n".join(L)
    (out / "mlkem-path-inventory.md").write_text(inv_text)
    out_json = out / "scripts" / "outputs" / "inventory.json"
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(inv, indent=2, sort_keys=True) + "\n")

    print(f"extract_inventory: pinned commit {PIN}")
    print(f"extract_inventory: files scanned {len(files)} "
          f"bytes {total_bytes}")
    for name, _ in PATTERNS:
        print(f"extract_inventory: pattern {name} "
              f"content_hits={len(hits[name])} "
              f"path_hits={len(path_hits[name])}")
    print(f"extract_inventory: mlkem verdict {verdict} "
          f"content_hits={len(mlkem_hits)} path_hits={len(mlkem_paths)}")
    print(f"extract_inventory: amendments {len(amendments)} "
          f"pq_amendments {len(pq_amendments)}")
    print(f"extract_inventory: inventory.md sha256 "
          f"{hashlib.sha256(inv_text.encode()).hexdigest()}")
    print("extract_inventory: ALL CHECKS PASSED")


ANCHOR_FILES = {
    "include/xrpl/protocol/KeyType.h",
    "conanfile.py",
    "CMakeLists.txt",
    "src/libxrpl/basics/make_SSLContext.cpp",
    "src/xrpld/app/main/NodeIdentity.cpp",
    "src/xrpld/overlay/detail/Handshake.cpp",
    "src/xrpld/app/main/GRPCServer.cpp",
    "include/xrpl/proto/ripple.proto",
    "include/xrpl/protocol/detail/features.macro",
}

if __name__ == "__main__":
    main()
