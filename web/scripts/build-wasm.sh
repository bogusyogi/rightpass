#!/usr/bin/env bash
# Reproducible build of web/pkg (package name `rp-wasm`) from the published crate rightkit-vault-wasm.
#   inputs : web/wasm/Cargo.toml (exact crate pin) + web/wasm/Cargo.lock (every transitive crate), rust-toolchain.toml
#            (rustc), WASM_BINDGEN_VERSION below (the CLI, equal to the crate's wasm-bindgen dependency)
#   output : web/pkg/rp_wasm.js, rp_wasm_bg.wasm, *.d.ts, and web/pkg/wasm-build.json (pin and SHA-256, for provenance)
# Needs: rustup target wasm32-unknown-unknown, and `wasm-bindgen` on PATH at exactly WASM_BINDGEN_VERSION
#        (install it with --version 0.2.130 --locked). The script checks both and never installs anything.
set -euo pipefail

WASM_BINDGEN_VERSION="0.2.130"
CRATE="rightkit-vault-wasm"
MAX_MEMORY=268435456 # 256 MiB, WASM_HEAP_CEILING_BYTES in src/crypto/wasm.ts; a multiple of 64 KiB

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
manifest="$here/wasm/Cargo.toml"
lock="$here/wasm/Cargo.lock"
out="$here/pkg"

test -f "$lock" || { echo "web/wasm/Cargo.lock is missing: generate it once with an allowed lockfile run for web/wasm/Cargo.toml and commit it" >&2; exit 1; }

pinned="$(sed -n 's/^rightkit-vault-wasm = "=\(.*\)"$/\1/p' "$manifest")"
test -n "$pinned" || { echo "$CRATE is not pinned with = in $manifest" >&2; exit 1; }
locked="$(awk -v c="$CRATE" '$0=="name = \"" c "\""{getline; gsub(/version = |"/,""); print; exit}' "$lock")"
test "$locked" = "$pinned" || { echo "Cargo.lock has $CRATE $locked, Cargo.toml pins $pinned" >&2; exit 1; }
bg_locked="$(awk '$0=="name = \"wasm-bindgen\""{getline; gsub(/version = |"/,""); print; exit}' "$lock")"
test "$bg_locked" = "$WASM_BINDGEN_VERSION" || { echo "Cargo.lock has wasm-bindgen $bg_locked, expected $WASM_BINDGEN_VERSION" >&2; exit 1; }
cli="$(wasm-bindgen --version | awk '{print $2}')"
test "$cli" = "$WASM_BINDGEN_VERSION" || { echo "wasm-bindgen CLI is $cli, expected $WASM_BINDGEN_VERSION" >&2; exit 1; }

# Paths are remapped so the .wasm does not embed the build machine's home or checkout location.
export RUSTFLAGS="-C link-arg=--max-memory=$MAX_MEMORY --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$here=/web"
unset CARGO_ENCODED_RUSTFLAGS
target_dir="$here/wasm/target"
cargo build --locked --manifest-path "$manifest" --target-dir "$target_dir" \
  -p "$CRATE" --lib --release --target wasm32-unknown-unknown

rm -rf "$out"
wasm-bindgen --target web --out-dir "$out" --out-name rp_wasm \
  "$target_dir/wasm32-unknown-unknown/release/${CRATE//-/_}.wasm"

for f in rp_wasm.js rp_wasm_bg.wasm; do test -s "$out/$f" || { echo "wasm-bindgen did not write $f" >&2; exit 1; }; done
for name in abi_version kdf_capacity_kib generate_password VaultCore; do
  grep -Eq "export .*\\b$name\\b" "$out/rp_wasm.js" || { echo "rp_wasm.js does not export $name" >&2; exit 1; }
done
sha="$(sha256sum "$out/rp_wasm_bg.wasm" | awk '{print $1}')"
printf '{\n  "crate": "%s",\n  "version": "%s",\n  "wasmBindgen": "%s",\n  "maxMemoryBytes": %s,\n  "rp_wasm_bg.wasm": "%s"\n}\n' \
  "$CRATE" "$pinned" "$WASM_BINDGEN_VERSION" "$MAX_MEMORY" "$sha" > "$out/wasm-build.json"
echo "built web/pkg: $CRATE $pinned, wasm-bindgen $WASM_BINDGEN_VERSION, sha256 $sha"
