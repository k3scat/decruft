// Builds the CLI and the elevated helper for `bundle.externalBin`, which installs them next to the app, where
// both the app and the CLI look for the helper. Tauri wants the target triple in each staged name and copies
// them into the Cargo target folder on every build, over the workspace's own binaries of the same name, so
// only the bundle config (src-tauri/tauri.bundle.json) lists them.
import { $ } from "bun";

const TRIPLE = "x86_64-pc-windows-msvc";

await $`cargo build --release -p decruft -p decruft-helper`;
for (const name of ["decruft", "decruft-helper"]) {
  await Bun.write(`src-tauri/binaries/${name}-${TRIPLE}.exe`, Bun.file(`../target/release/${name}.exe`));
}
