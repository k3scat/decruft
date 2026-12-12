# Decruft

[![CI](https://github.com/k3scat/decruft/actions/workflows/ci.yml/badge.svg)](https://github.com/k3scat/decruft/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

Decruft is an open-source hygiene tool for Windows that audits first. It reports what is left
over, risky or wasting space, with the evidence behind each finding, and removes something only
when you ask for that specific finding. Scanning and planning only read. Nothing is removed
without an explicit confirmation. Every removal is recorded before anything is deleted; removed
registry entries and certificates can be restored, deleted files and driver packages cannot, and
the plan says which before you confirm. Anything that needs administrator rights is done by a
separate helper started for that one operation behind its own UAC prompt.

## Status

Decruft is early, pre-release software. There are no releases yet: build it from source. Neither
releases nor what you build are code-signed. The elevated removal paths have been verified on the
author's machine and in Windows Sandbox, but not on a broad range of machines.
Read a plan before you confirm it, and try removals on a machine you can restore.

## What it scans

| Module | Reports | Can remove |
| --- | --- | --- |
| `certs` | Trusted root certificates with a private key on the machine, disabled by Microsoft, outside Microsoft's root program, with weak keys, or expired | Machine roots outside the program (administrator, undoable); nothing Windows requires or Microsoft vouches for |
| `leftovers` | What outlived uninstalled software: app entries, startup entries, tasks, services, firewall rules, `PATH` entries and shell extensions pointing at missing files, stale application data folders | App entries, `Run`/`RunOnce` values, `PATH` entries, shell extension handlers (undoable; machine-wide ones need administrator) |
| `drivers` | Driver packages no device uses; driver files in the bundled [LOLDrivers](https://www.loldrivers.io) list of vulnerable and malicious drivers | Superseded driver packages (administrator, permanent) |
| `junk` | Temporary files and caches: Windows, crash dumps, shader caches, browser caches, package manager caches | Every location (permanent; machine-wide ones need administrator) |
| `privilege` | Files and folders that non-administrators can change although Windows runs them with administrator, SYSTEM or kernel rights | Nothing: the fix is correcting permissions |
| `startup` | What starts by itself: unsigned programs, programs in temporary or download folders, inline or downloaded commands, persistence points such as IFEO debuggers, Winlogon values and WMI subscriptions | Nothing: report only |

The criteria of every rule are in [docs/scanners.md](docs/scanners.md).

## Install and build

Releases are published on the [releases page](https://github.com/k3scat/decruft/releases); the
newest installer is always at
[`releases/latest/download/decruft_windows_x64.msi`](https://github.com/k3scat/decruft/releases/latest/download/decruft_windows_x64.msi),
and `decruft_windows_x64.zip` holds only the command line and the helper. They are not
code-signed, so SmartScreen warns before running them ("Windows protected your PC"). Check the
download against `checksums.txt` and its build provenance first, as
[docs/releasing.md](docs/releasing.md#verifying-a-download) shows.

To build from source, you need 64-bit Windows with:

- the Rust MSVC toolchain (`x86_64-pc-windows-msvc`, 1.92 or newer, from rustup) and the Visual
  Studio Build Tools with the C++ workload
- for the desktop app: [Bun](https://bun.sh) and the Microsoft Edge WebView2 runtime (Windows 11
  has it)

Command line only:

```
cargo build --release -p decruft -p decruft-helper
```

This produces `target\release\decruft.exe` and `target\release\decruft-helper.exe`. Install both
together in a folder only administrators can change, such as `C:\Program Files\Decruft`: release
builds of the helper refuse to run from anywhere else.

Desktop app and installer (Tauri 2, React):

```
cd app
bun install --frozen-lockfile
bun run tauri dev    # run the app in development
bun run bundle       # the MSI, with release builds of the app, CLI and helper
```

`bun run bundle` writes `target\release\bundle\msi\Decruft_<version>_x64_en-US.msi`. It installs
the app, `decruft.exe` and `decruft-helper.exe` per machine into `C:\Program Files\Decruft`, with a
Start menu shortcut. It does not add the folder to `Path` and does not include WebView2.

## Usage

```
decruft modules                          # list the scanners
decruft scan [MODULE]... [--json]        # report; changes nothing
decruft plan junk "<subject_id>"         # what removing one subject would do
decruft apply junk "<subject_id>"        # shows the plan only
decruft apply junk "<subject_id>" --yes  # removes it
decruft apply drivers --all-of driver.package.superseded --except oem14.inf --yes
decruft history [--elevated]             # removals, newest first
decruft undo <record id>                 # restore an undoable removal
decruft ignore add certs "<subject_id>" --rule cert.root.not-in-program --reason "Our proxy's root"
decruft ignore list | remove ...
decruft baseline save | show             # snapshot the findings
decruft diff [--fail-on-new]             # what changed since the baseline
decruft schedule enable [--daily] | status | disable
decruft mcp [--allow-changes]            # Model Context Protocol server for AI agents
```

A finding Decruft can remove prints its subject id (`id: ...`) and is marked `[removable]` or
`[removable with administrator approval]`. Ignored findings are labelled and counted, never
hidden. `diff` and the scheduled check are tripwires, not guarantees; a full `scan` is
authoritative. Details: [removal and the elevated helper](docs/removal.md),
[ignore list, baseline and scheduled check](docs/baseline.md).

`decruft mcp` serves AI agents over stdin and stdout and is read-only by default.
`--allow-changes` lets an agent remove junk files and per-user entries without asking you again,
so only add it if you accept that. Tools and registration: [docs/agents.md](docs/agents.md).

## Security

Removal requests carry only a module and a subject id; Decruft scans again and derives what to
delete from the live system, never from the request. The threat model, the limits of the
elevated helper, the scheduled check and the MCP server, and how to report a vulnerability
privately are in [SECURITY.md](SECURITY.md).

## Contributing

Bug reports and pull requests are welcome. Before sending a change, run:

```
cd app && bun install --frozen-lockfile && bun run build && bun test && cd ..
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The frontend must be built first because the workspace includes the app. On Linux,
`cargo test -p decruft-core` runs the portable tests. The tests never elevate; some read real
machine state, and everything that only happens elevated is checked by hand following
[docs/elevated-test-plan.md](docs/elevated-test-plan.md).

How versions are bumped, tagged and released, and how to dry-run the release pipeline:
[docs/releasing.md](docs/releasing.md).

New scanners and rules report only. A rule becomes removable only when the removal is derived
from a fresh scan, and every rule must be classified in `removability_cases` in
`crates/core/src/remediate/tests.rs`; a test fails until it is. Junk locations live in
[`crates/core/src/junk/rules.toml`](crates/core/src/junk/rules.toml), which documents its fields;
`cargo test` checks that no rule covers a protected folder or overlaps another.

Refresh the LOLDrivers snapshot before a release with `uv run tools/loldrivers.py`. Decruft
itself never goes online.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option. Unless you state otherwise, any contribution you
submit for inclusion is dual licensed as above, without any additional terms or conditions.

## Acknowledgements

[`crates/core/src/drivers/vulnerable/loldrivers.txt`](crates/core/src/drivers/vulnerable/loldrivers.txt)
is derived from the [LOLDrivers](https://github.com/magicsword-io/LOLDrivers) dataset, licensed
under the Apache License, Version 2.0. It keeps only hashes, names, categories, LOLDrivers ids and
CVE numbers; its header records the upstream commit and date. See [NOTICE](NOTICE).
