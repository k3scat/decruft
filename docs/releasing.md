# Releasing

Releases are built and published by
[`.github/workflows/release.yml`](../.github/workflows/release.yml) when a `v*` tag is pushed.
Nothing is built or signed on a developer machine.

## Version

The version is kept in two files, which must agree:

- `Cargo.toml`, `[workspace.package] version`: every crate inherits it, and so does the MSI,
  since `tauri.conf.json` sets no version and Tauri then reads the app crate's
- `app/package.json`, `version`

A version is `X.Y.Z`, or `X.Y.Z-N` for a pre-release: the MSI keeps a pre-release only as a
number, its fourth version field, so `-rc.1` cannot be built. To bump:

```
# edit both files, then update the workspace's own entries in Cargo.lock
cargo update --workspace
git commit -am "Release 0.2.0"
```

Refresh the LOLDrivers snapshot first if it is old (`uv run tools/loldrivers.py`).

## Dry run

Run the whole pipeline on `main` without publishing anything:

```
gh workflow run release.yml --ref main
gh run watch
gh run download <run id> -n release   # the MSI, the zip and checksums.txt
```

The dry run also creates a provenance attestation for its build, as a tag would, so that a
broken attestation step shows up before a tag freezes the workflow.

## Release

Push the tag of a commit on `main` whose CI passed:

```
git tag -a v0.2.0 -m "Decruft 0.2.0"
git push origin v0.2.0
```

The workflow then:

1. **verify**: the tag must equal `v` + the version in `Cargo.toml` and `app/package.json`, and
   be on `main`
2. **ci**: runs [`ci.yml`](../.github/workflows/ci.yml) as for a push to `main`
3. **build** (Windows): `bun run bundle` builds the MSI with fresh release builds of the app,
   CLI and helper; the CLI, helper, licenses and a README go into a zip. It checks that the MSI
   carries the version, the zip holds exactly those files and its `decruft.exe --version`
   reports the version, then writes `checksums.txt` (SHA-256)
4. **attest**: checks the checksums and records a signed build provenance attestation for
   `decruft_windows_x64.msi` and `decruft_windows_x64.zip`
5. **publish**: creates the GitHub release with the three files, a fixed preface (unsigned
   builds, how to verify) and notes generated from the merged pull requests, grouped by label as
   [`.github/release.yml`](../.github/release.yml) sets out. A version with `-N` is marked
   pre-release.

Asset names carry no version, so
`https://github.com/k3scat/decruft/releases/latest/download/decruft_windows_x64.msi` always
points to the newest release that is not a pre-release.

If a step fails before **publish**, nothing is public: delete the tag
(`git push origin :refs/tags/v0.2.0`, `git tag -d v0.2.0`), fix `main` and tag again.

## Verifying a download

Checksum, in PowerShell (compare with the line in `checksums.txt`):

```
Get-FileHash decruft_windows_x64.msi
```

or with `sha256sum -c checksums.txt --ignore-missing` where coreutils are available.

Provenance, with the [GitHub CLI](https://cli.github.com):

```
gh attestation verify decruft_windows_x64.msi --repo k3scat/decruft --source-ref refs/tags/v0.2.0
```

This proves the file was built by this repository's workflow from that tag. It does not replace
code signing: the files are unsigned, and SmartScreen warns before running them.
