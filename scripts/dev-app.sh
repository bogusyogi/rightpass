#!/usr/bin/env bash
# Dev build of the desktop app for the dev-build workflow (ci:dev-app).
# macOS: <target dir>/release/bundle/macos/RightPass.app, unsigned; sign it separately.
# Windows: <target dir>/release/rightpass.exe with the engine beside it, uploaded unsigned.
# <target dir> is CARGO_TARGET_DIR when set (the gate builds elsewhere), else ./target.
# Both are also staged in dist-dev/ for the manual dev-build workflow.
# No updater artifacts: those need the suite updater key, which a dev build never holds.
set -euo pipefail
cd "$(dirname "$0")/.."
target_dir="${CARGO_TARGET_DIR:-target}"

host="$(rustc -vV | sed -n 's/^host: //p')"
test -n "$host"
ext=""
case "$host" in *windows*) ext=".exe" ;; esac

pnpm build
cargo build --locked --release -p rightpass-engine -p rightpass-browser-host
# Not shipped in the dev app yet, built so CI compiles them: the workload broker (W4-08) and the Windows passkey
# provider (W2-03; a stub off Windows).
cargo build --locked --release -p rightpass-workload-broker -p rightpass-win-passkey -p rightpass-apple-ffi -p rightpass-android-ffi
# Lint every crate the way the gated compile does, so new code is checked even while the gate's Class A is blocked.
cargo clippy --locked --release --workspace --all-targets -- -D warnings
mkdir -p src-tauri/binaries
cp "$target_dir/release/rightpass-engine$ext" "src-tauri/binaries/rightpass-engine-$host$ext"
# The browser native-messaging host ships beside the engine; its manifests are registered by the installer.
cp "$target_dir/release/rightkit-vault-native-host$ext" "src-tauri/binaries/rightkit-vault-native-host-$host$ext"

overrides='{"build":{"beforeBuildCommand":""},"bundle":{"createUpdaterArtifacts":false}}'
rm -rf dist-dev && mkdir -p dist-dev
case "$host" in
  *apple-darwin)
    pnpm exec tauri build --ci --bundles app --config "$overrides"
    ditto -c -k --keepParent "$target_dir/release/bundle/macos/RightPass.app" dist-dev/RightPass-macos.zip
    ;;
  *windows*)
    pnpm exec tauri build --ci --no-bundle --config "$overrides"
    cp "$target_dir/release/rightpass.exe" "$target_dir/release/rightpass-engine.exe" "$target_dir/release/rightkit-vault-native-host.exe" dist-dev/
    ;;
  *) echo "dev-app: no dev build for $host" >&2; exit 1 ;;
esac
