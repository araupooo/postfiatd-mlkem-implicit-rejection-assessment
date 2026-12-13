#!/usr/bin/env python3
"""Compile and run mlkem_negative.c against a liboqs build.
Usage: run_negative.py [scale]   (scale>1 = smoke mode)
liboqs location: $LIBOQS_BUILD, else ./vendor/liboqs/build relative
to this script. If no liboqs build is found, prints UNMEASURED with
the exact missing dependency and exits 2 -- it never fabricates
results. Prints environment and the unedited harness output.
Stdlib only.
SPDX-License-Identifier: MIT
"""
import os, platform, resource, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))

def main():
    scale = sys.argv[1] if len(sys.argv) > 1 else "1"
    build = os.environ.get("LIBOQS_BUILD") or os.path.join(
        HERE, "vendor", "liboqs", "build")
    lib = os.path.join(build, "lib", "liboqs.a")
    inc = os.path.join(build, "include")
    print("date_utc:", subprocess.run(
        ["date", "-u", "+%Y-%m-%dT%H:%M:%SZ"],
        capture_output=True, text=True).stdout.strip())
    print("platform:", platform.platform())
    print("machine:", platform.machine())
    print("python:", platform.python_version())
    cc = subprocess.run(["cc", "--version"], capture_output=True, text=True)
    print("cc:", cc.stdout.splitlines()[0] if cc.stdout else "UNAVAILABLE")
    print("liboqs_build:", "present" if os.path.isfile(lib) else "absent")
    if not os.path.isfile(lib):
        print("UNMEASURED: liboqs static library not found at "
              "vendor/liboqs/build/lib/liboqs.a (set LIBOQS_BUILD or "
              "build pinned liboqs 0.16.0; see README). No negative-"
              "test results are reported without the library.")
        return 2
    with tempfile.TemporaryDirectory() as td:
        exe = os.path.join(td, "mlkem_negative")
        cmd = ["cc", "-O3", "-Wall", "-Wextra", "-I" + inc,
               os.path.join(HERE, "mlkem_negative.c"), lib,
               "-lcrypto", "-o", exe]
        print("compile_cmd:", " ".join(
            ["cc", "-O3", "-Wall", "-Wextra", "-I<liboqs>/include",
             "mlkem_negative.c", "<liboqs>/lib/liboqs.a", "-lcrypto",
             "-o", "mlkem_negative"]))
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stdout); print(r.stderr, file=sys.stderr)
            print("FATAL: compile failed"); return 1
        r = subprocess.run([exe, scale], capture_output=True, text=True)
        sys.stdout.write(r.stdout)
        if r.stderr:
            sys.stderr.write(r.stderr)
        ru = resource.getrusage(resource.RUSAGE_CHILDREN)
        print(f"peak_child_rss_kib: {ru.ru_maxrss}")
        print("harness_exit_code:", r.returncode)
        return r.returncode

if __name__ == "__main__":
    sys.exit(main())
