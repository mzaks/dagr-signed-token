#!/usr/bin/env bash
# Benchmark harness for dagr-signed-token.
#
# Builds each language OPTIMIZED, runs its in-process `bench` (warm-up + 50k reps of
# mint & verify, correctness-gated), and tabulates ns/op + token size. Four languages
# (Rust/Swift/TS/Python) also bench an equivalent classic HS256 JWT via that language's
# real JWT library (jsonwebtoken / JWTKit / jsonwebtoken / PyJWT), same claims, for a
# size + speed comparison. (Python is a ctypes binding over the Rust cdylib; Swift's JWTKit
# baseline is a standalone SwiftPM package under examples/swift-jwt-bench — both keep the
# demo/cross-lang builds zero-dep.) Rust and Python additionally bench a standards-based
# CWT/COSE token (RFC 8392 / RFC 9052 COSE_Mac0) — the *binary* peer of JWT, where the size
# story is the honest one: CBOR is already compact, so Dagr lands near parity, not ~48%.
# Rust uses a tuned native stack (`coset` + `ciborium` + `ring`, the same HMAC as its Dagr
# row → a fair efficiency test); Python uses the `pycose` reference library (read its ns/op
# as a library artifact, its 200 B size as the platform-independent fact).
#
# CAVEATS (read before drawing conclusions):
#  • Not a fair JWT fight, by design — Dagr is a typed binary graph with cross-language
#    byte-identity + verify-before-parse; JWT is base64url JSON. The size gap is the
#    honest headline; speed is runtime/crypto-dependent.
#  • Crypto differs per language (Rust/Mojo hand-roll SHA-256 — Mojo on the target's own
#    SHA instructions: ARMv8 crypto, x86-64 SHA-NI, else scalar; Swift=CommonCrypto on
#    macOS and hand-rolled elsewhere,
#    TS=node:crypto, Odin=core:crypto). So verify time reflects the platform's crypto too,
#    not just the format read.
#  • JWT-lib overheads differ too: JWTKit (Swift) is async + BoringSSL HMAC, jsonwebtoken
#    (Rust/TS) is sync native, PyJWT is pure Python — so the `jwt` rows aren't comparable to
#    each other, only each to its own language's `dagr` row.
#  • Go, C++, C, Java and pure Python bench Dagr only (no JWT baseline yet). C and C++ mint
#    through the arena (their direct builders don't write a header yet); Go and C/C++ verify
#    with HMAC from Go's stdlib / examples/c/hmac_sha256.h (ARMv8 SHA instructions when
#    available), Java with javax.crypto. Pure Python runs 5k reps (it is ~100x slower).
#  • Numbers are wall-clock ns/op on THIS machine; treat as ratios, not absolutes.
#  • Each language runs RUNS times (default 5) after one discarded run, and the table shows
#    the medians: the first run after a build can be 1.5x slower than the rest.
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$(pwd)"

if command -v dagr >/dev/null 2>&1; then
  echo "== [gen] dagr build (dagr CLI found — regenerating gen/) =="
  dagr build --schema "$ROOT/schema.py" --receipt "$ROOT/dagr.lock.json" >/dev/null
else
  echo "== [gen] using committed gen/ (dagr CLI not on PATH) =="
fi

echo "== [build] optimized binaries =="
# `bench` feature: RustCrypto HMAC for Dagr (real-crypto) + the `jsonwebtoken` crate as
# the JWT baseline (proper real-world lib). Off by default → the demo stays zero-dep.
cargo build --release --quiet --features bench --manifest-path examples/rust/Cargo.toml
RUST=(./examples/rust/target/release/dst)
swiftc -O gen/swift/Sources/dagr_signed_token/*.swift examples/swift/Crypto.swift examples/swift/main.swift -o examples/swift/dst-swift
SWIFT=(./examples/swift/dst-swift)
# Swift JWT baseline = Vapor's JWTKit (real lib, like Rust/TS jsonwebtoken). Own SwiftPM
# package so the demo/cross-lang Swift build above stays zero-dep (plain swiftc).
swift build --package-path examples/swift-jwt-bench -c release >/dev/null
SWIFT_JWT=(./examples/swift-jwt-bench/.build/release/swift-jwt-bench)
TS=(npx --yes tsx examples/typescript/demo.ts)
MOJO_PIXI="${MOJO_PIXI:-$ROOT/examples/mojo/pixi.toml}"
pixi run --manifest-path "$MOJO_PIXI" mojo build -I "$ROOT/gen/mojo" \
  "$ROOT/examples/mojo/main.mojo" -o "$ROOT/examples/mojo/dst-mojo" >/dev/null
MOJO=(pixi run --manifest-path "$MOJO_PIXI" "$ROOT/examples/mojo/dst-mojo")
odin build examples/odin -out:examples/odin/dst-odin -o:speed
ODIN=(./examples/odin/dst-odin)
(cd examples/go && go build -o dst-go .)
GO=(./examples/go/dst-go)
c++ -std=c++17 -O2 -I gen/cpp/include examples/cpp/main.cpp -o examples/cpp/dst-cpp
CPP=(./examples/cpp/dst-cpp)
cc -std=c11 -O2 -I gen/c/include examples/c/main.c -lm -o examples/c/dst-c
C=(./examples/c/dst-c)
# A JDK 22+: JAVA_HOME when set, else a `javac` on PATH that runs (macOS ships a stub), else
# Homebrew's keg-only openjdk.
JAVA_BIN="${JAVA_HOME:+$JAVA_HOME/bin/}"
if [ -z "$JAVA_BIN" ] && ! javac -version >/dev/null 2>&1 && [ -x /opt/homebrew/opt/openjdk/bin/javac ]; then
  JAVA_BIN=/opt/homebrew/opt/openjdk/bin/
fi
rm -rf examples/java/build
"${JAVA_BIN}javac" --release 22 -d examples/java/build $(find gen/java/src/main/java -name '*.java') examples/java/Main.java
JAVA=("${JAVA_BIN}java" -cp examples/java/build Main)
PYPURE=(python3 examples/python/demo.py)
# Python = a ctypes binding over the Rust cdylib; PyJWT is its classic-JWT baseline, set up
# best-effort in a cached bench-only venv (skipped, with just the dagr row, if unavailable).
cargo build --release --quiet --manifest-path examples/python-ffi/dagr_token_ffi/Cargo.toml
PYFFI=(python3 examples/python-ffi/bench.py)
PYVENV="$ROOT/examples/python-ffi/.bench-venv"
[ -x "$PYVENV/bin/python" ] || python3 -m venv "$PYVENV" >/dev/null 2>&1 || true
if [ -x "$PYVENV/bin/python" ]; then
  # PyJWT = classic-JWT baseline; pycose (+cbor2<6, whose 6.x decodes tag values as tuples
  # that pycose 1.1.0 rejects) = the standards-based CWT/COSE peer. Both best-effort.
  "$PYVENV/bin/python" -c "import jwt" 2>/dev/null || "$PYVENV/bin/pip" install -q pyjwt >/dev/null 2>&1 || true
  "$PYVENV/bin/python" -c "import pycose, cbor2" 2>/dev/null || "$PYVENV/bin/pip" install -q pycose 'cbor2<6' >/dev/null 2>&1 || true
  "$PYVENV/bin/python" -c "import jwt" 2>/dev/null || "$PYVENV/bin/python" -c "import pycose" 2>/dev/null \
    && PYFFI=("$PYVENV/bin/python" examples/python-ffi/bench.py)
fi

bench_rust()   { "${RUST[@]}"   bench; }
bench_swift()  { "${SWIFT[@]}"  bench; "${SWIFT_JWT[@]}"; }   # dagr + JWTKit baseline
bench_ts()     { "${TS[@]}"     bench; }
bench_python() { "${PYFFI[@]}"; }                            # dagr (ctypes→Rust) + PyJWT + CWT/COSE baselines
bench_mojo()   { "${MOJO[@]}"   bench; }
bench_odin()   { "${ODIN[@]}"   bench; }
bench_go()     { "${GO[@]}"     bench; }
bench_cpp()    { "${CPP[@]}"    bench; }
bench_c()      { "${C[@]}"      bench; }
bench_java()   { "${JAVA[@]}"   bench; }
bench_pypure() { "${PYPURE[@]}" bench; }                     # the pure-Python target: 5k reps

LANGS=(rust swift ts python mojo odin go cpp c java pypure)
RUNS="${RUNS:-5}"
RAW="$(mktemp)"; OUT="$(mktemp)"; trap 'rm -f "$RAW" "$OUT"' EXIT

echo
echo "== [run] mint + verify (50k reps each, median of $RUNS runs, ns/op) =="
for l in "${LANGS[@]}"; do
  printf '  %-6s …\n' "$l"
  "bench_$l" > /dev/null || { echo "  $l FAILED"; exit 1; }
  for _ in $(seq "$RUNS"); do
    "bench_$l" | grep '^BENCH' >> "$RAW" || { echo "  $l FAILED"; exit 1; }
  done
done
python3 - "$RAW" > "$OUT" <<'PY'
import statistics, sys
rows = {}
for line in open(sys.argv[1]):
    _, lang, impl, mint, verify, size = line.split()
    rows.setdefault((lang, impl, size), []).append(
        [int(x.split("=")[1]) for x in (mint, verify)])
for (lang, impl, size), runs in rows.items():
    mint, verify = (round(statistics.median(c)) for c in zip(*runs))
    print("BENCH", lang, impl, f"mint={mint}", f"verify={verify}", size)
PY

echo
awk '
  BEGIN { printf "  %-7s %-5s %10s %10s %8s\n", "lang", "impl", "mint(ns)", "verify(ns)", "size(B)";
          printf "  %-7s %-5s %10s %10s %8s\n", "-------", "-----", "--------", "----------", "-------" }
  { split($4,a,"="); split($5,b,"="); split($6,c,"=");
    printf "  %-7s %-5s %10d %10d %8d\n", $2, $3, a[2], b[2], c[2] }
' "$OUT"

echo
echo "== [size] Dagr vs classic JWT =="
awk '$3=="dagr"{d[$2]=$6} $3=="jwt" && j==""{j=$6}
  END { split(j,jj,"="); for (l in d) { split(d[l],dd,"="); ds=dd[2]; js=jj[2]; break }
        printf "  Dagr token: %d B   |   classic JWT: %d B   →  Dagr is %.0f%% smaller\n", ds, js, (1-ds/js)*100 }
' "$OUT"

# vs CWT/COSE the gap is different: CBOR is already binary+compact, so Dagr lands near parity
# (this run's numbers, not a fixed claim). Printed when a `cwt` row is present — Rust's
# `coset` row runs first, so it is the one compared.
awk '$3=="dagr"{d[$2]=$6} $3=="cwt" && c==""{c=$6}
  END { if (c=="") exit; split(c,cc,"="); for (l in d) { split(d[l],dd,"="); ds=dd[2]; break } cs=cc[2];
        diff=(cs-ds)/cs*100; word=(ds<=cs)?"smaller":"larger"; if (diff<0) diff=-diff;
        printf "  Dagr token: %d B   |   CWT/COSE (COSE_Mac0, HS256): %d B   →  Dagr is %.0f%% %s\n", ds, cs, diff, word }
' "$OUT"

echo
echo "== DONE =="
