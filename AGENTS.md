# AGENTS.md

Orientation for an agent or engineer picking this repo up cold. Read this before
touching code. It records what is built, what is proven, what is deliberately
deferred, and the traps that already cost time.

Last updated: 2026-12-26. `v1.2.14` is the latest published release (2026-11-23).
The current tree (`1.3.0`, unreleased on `master`) adds encrypted full-state
`synapse backup` v2 (`essentials` default preset, category selection,
pre-capture/pre-restore previews, and clean-machine cross-home recovery) plus
hardened `synapse stack` / Fish secret loading (`secrets.fish`).

---

## What Synapse is

Synapse installs and version-manages an AI coding harness, captures the user's portable OMP
stack into Skillshare's tracked Git repository, and provides encrypted selective/full OMP backups.
Nix resolves packages; Git carries skills, agents, plugin origins/snapshots, secret-free MCP
definitions, and optional encrypted secret snapshots; `synapse backup` handles encrypted
portable or full-state archives.

```
synapse install                                          # TUI package selector
synapse stack capture --with-secrets                     # write .synapse/stack in Skillshare Git
synapse stack restore --remote <git-url> --git-root root # clone only
synapse stack restore --trust --with-secrets             # apply reviewed stack and secrets
synapse backup capture --output omp.age --confirm-stopped # essentials backup (default)
synapse backup capture --preview                         # inspect categories & estimated sizes
synapse backup restore --input omp.age --trust --confirm-stopped # clean-machine or same-home restore
synapse auto-update enable                               # daily scheduler
```

Managed packages, each acquired differently on purpose:

| Package | Version | How, and why that way |
|---|---|---|
| herdr | 0.9.0 | `pkgs.herdr` from `nixos-unstable`. (`nix/herdr.nix` remains as legacy fallback.) |
| omp | 19.8.11 | npm `@oh-my-pi/pi-coding-agent`, bun-wrapped. Published to npm only, `dist/cli.js` is a prebundled bun script. Per-platform natives resolve through `optionalDependencies`. |
| skillshare | 0.20.29 | Prebuilt GitHub release tarball, sha256 from upstream `checksums.txt`. Chosen over `buildGoModule` to avoid re-pinning `vendorHash` on every bump. |

`supermemory-mcp` is deliberately **not** a managed package. MCP v1 is deprecated
upstream; the current form is a hosted endpoint (`https://mcp.supermemory.ai/mcp`)
consumed as config plus an API key. There is nothing to build. It belongs in future
native MCP adapter work, not the package list.

---

## Status

`v1.1.0`, `v1.2.0`, and `v1.2.14` are released. Encrypted portable-secret sync
shipped in the `v1.2.x` line. Unreleased `1.3.0` work on `master` adds:

- `synapse backup` v2 with default `essentials` preset, optional category selection
  (`conversations` + blobs, `memories`, `browser`, `caches`, `credentials`, `--with-secrets`),
  `--preview` / `--json` / `--interactive` planning, clean-machine cross-home rebasing,
  and full `v1` archive backward compatibility.
- Shared `src/omp.rs` layout/Skillshare/rebasing/dependency inspection and Fish `secrets.fish`.

**Released v1.1/v1.2 evidence:**

- Real TUI install of all 3 packages through Nix; `state.json` + `install.log` written; exit 0
- All 4 lifecycle stages under `env -i PATH=/usr/bin:/bin` (launchd-minimal environment)
- launchd `enable → now → disable`, checked against `launchctl list`; plist removed on disable
- Installer harness including corrupted-checksum rejection, wget fallback, missing-sha256-tool abort
- Worker routing check verifies both bundled installer routes, the help route, method filtering, and 404 behavior

---

## Layout

```
src/
  main.rs          clap command tree, the only place subcommands are wired
  platform.rs      OS/arch detection, compile-time cfg!
  nix.rs           Nix discovery + version floor (2.24). resolve_bin() lives here
  omp.rs           Shared OMP/Skillshare discovery, ephemeral path filter, rebasing, dep checks
  state.rs         state.json read/write + flock lock. Atomic write-then-rename
  shell.rs         rc-file splicing with sentinel markers, bash/zsh/fish
  secrets.rs       age/scrypt snapshots, hidden prompts, private secrets.env + secrets.fish
  tui.rs           ratatui installer: selector, progress, per-package build
  test_utils.rs    XDG_ENV_LOCK — see Traps
  commands/
    status.rs list.rs log.rs doctor.rs version.rs
    update.rs rollback.rs uninstall.rs setup.rs auto_update.rs
    backup.rs v2 essentials/selective/full encrypted backup, preview, verify, cross-home restore + v1 compat
    stack.rs  capture/restore/status/preview: OMP profiles/plugins, MCP portability, Skillshare Git handoff
nix/
  herdr.nix        legacy x86_64-darwin fallback
  skillshare.nix   prebuilt tarball per system, hashes from upstream checksums.txt
  omp.nix          buildNpmPackage + bun wrapper, per-platform natives asserted
  bun.nix          pinned bun; omp rejects nixpkgs' current version at runtime
  omp/             package.json + lock so npm resolves the full runtime tree
flake.nix          packages.{herdr,skillshare,omp,synapse,harness}, devShell
install.sh         POSIX sh installer. Not bash. Verifies sha256 before install
worker.js          Cloudflare Worker serving the stable install URL
wrangler.toml      Cloudflare Worker deployment config
ci/
  lifecycle.sh         install/update/rollback/uninstall, asserts outcomes
  offline-commands.sh  read-only commands with no config and no network
  shell-check.sh       generated rc is valid, sets PATH, idempotent
  install-check.sh     installer against a localhost fake release
  worker-check.mjs     worker routing + install.sh parity checks
  check-nix-version.sh runner Nix satisfies the same floor synapse enforces
  scheduler-env.sh     minimal scheduler env & cleanup harness
  setup-rust.sh        self-hosted Rust bootstrap
tests/lock_contention.rs  cross-process lock behaviour
```

Roughly 25.6k lines of Rust across `src/` (including comprehensive unit tests).

---

## Contracts

Break any of these and the pieces stop fitting together.

**Release assets.** `synapse-<version>-<target>.tar.gz`, bare crate version with
no leading `v` (tag `vX.Y.Z`, asset `synapse-X.Y.Z-...`). Current releases ship
these 2 ARM64 triples: `aarch64-apple-darwin` and `aarch64-unknown-linux-gnu`
(x86_64 support was dropped after `v1.2.14`). Each tarball holds one executable
named `synapse` at archive root, nothing else. `checksums.txt` sits alongside in
`sha256sum` format, bare filenames, no path prefixes.

**Install destination.** `$HOME/.local/bin/synapse`, override via
`SYNAPSE_INSTALL_DIR`.

**Installer env vars.** `SYNAPSE_VERSION` pins a tag. `SYNAPSE_BASE_URL` points
at an alternate asset host and is the seam `ci/install-check.sh` uses — https
anywhere, plain http only against 127.0.0.1/localhost, anything else refused.

**Managed package profile.** Packages live in `$HOME/.local/share/synapse/profile`, override with
`SYNAPSE_PROFILE` for isolated tests. Install/update removes and re-adds one profile element,
verifies `<profile>/bin/<package>` is executable, then writes state. Rollback re-adds the recorded
store path; uninstall removes the profile element before state.

**state.json.** Additive only. Unknown keys are ignored on read, so adding a
field is safe and removing one is not. Rollback history keeps 3 versions
(`HISTORY_LIMIT`). Always go through `set_package_with_path`; never insert a
`PackageRecord` literal, or history maintenance is silently skipped.

**Managed rc blocks.** Sentinel-delimited. Synapse never writes a user's main rc
outside its own markers. `install_uninstall_cycle_is_lossless` defends this.

---

**Portable stack & backups.** The default stack capture lives at `.synapse/stack` inside
Skillshare's actual `git_root`; capture never commits or pushes. Registry plugins require an exact
installed version. Declared Git plugins require a full SHA. Clean root Git checkouts are recorded
only when `HEAD` is known on `origin`; everything else is snapshotted without caches. `stack.json`
keeps MCP headers and environment values as references. `stack capture --with-secrets` writes their
resolved values to sibling `secrets.age` with age/scrypt passphrase encryption; the passphrase and
plaintext never enter Git. Restore writes mode-0600 `secrets.env` (bash/zsh) and `secrets.fish`
(fish) and configures supported shells to source them. `synapse backup capture` defaults to
`essentials` (`v2`) and supports `--preset full`, category toggles, `--preview`/`--json`, and
clean-machine cross-home restoration while keeping legacy `v1` full archives verifiable and
restorable.

## Traps

Each of these was a real bug, not a hypothetical.

**Never `Command::new("nix")`.** Use `nix::resolve_bin()`. launchd and cron run
with a minimal environment that excludes the Nix profile, so PATH-only lookup
fails with ENOENT under the scheduler while working perfectly in an interactive
shell — silently breaking the daily auto-update, which is a core v1 requirement.
Verify any change here with `env -i PATH=/usr/bin:/bin`, not just your shell.
The same suspicion applies to anything spawning a binary, reading an env var a
scheduler won't set, or assuming a TTY.

**Know what launchd actually provides.** Measured with a probe job, not assumed:
`HOME`, `USER`, `SHELL`, `PATH=/usr/bin:/bin:/usr/sbin:/sbin`, and `PWD=/`. It
does **not** provide `XDG_CONFIG_HOME` or the Nix profile bin dir. Every
scheduler bug below follows from one of those absences.

**Never fabricate a path from a missing env var.** `unwrap_or_default()` on
`HOME` yields a *relative* path that resolves against the CWD — and launchd runs
with `PWD=/`. That wrote plist files launchd never reads. The systemd branch was
worse: it fell back to `/tmp`, writing unit files systemd never loads while
reporting success. `state::config_dir()` had the same shape, which would have put
installed-package state in a world-writable directory that vanishes on reboot.
All three now resolve HOME, then the passwd database via `getpwuid_r`
(`state::home_dir()`), and error explicitly rather than inventing a location.
A wrong path that reports success is worse than a clean failure.

**Never trust the CWD.** `locate_flake_dir()` once preferred it, so a scheduled
`update --all` from `PWD=/` failed every package operation. Package attributes now use the public
`github:Cosmaxis/synapse` flake regardless of executable ancestors or CWD. A reviewed local
checkout requires explicit `SYNAPSE_FLAKE_DIR`; implicit local flake discovery is a code-execution
risk. Package operations use the dedicated Nix profile, never an unrooted `nix build`.

**One env lock, process-wide.** `crate::test_utils::XDG_ENV_LOCK`. Env vars are
process-global; a per-module `static Mutex` only excludes that module, so two
test modules each holding their own lock still race on `XDG_CONFIG_HOME`. Any
test touching it must hold *this* lock.

**Unique temp dirs need a counter, not a clock.** `tmpdir()` once keyed on
`subsec_nanos()` and parallel tests collided on one path, stomping each other's
lock files. Use `tempfile::TempDir` or an `AtomicU64`. Run the suite 10x before
believing a flake is fixed; a single green run proves nothing.

**Manual `nix build` writes `./result` unless given `--no-link`.** Gitignored; never commit it.

**Read-only commands must not create a lock.** `ci/offline-commands.sh` and
`tests/lock_contention.rs` assert this. `status`, `list`, `log`, `version`, `doctor` stay lock-free.

**The TUI's final screen waits for `q`.** It is not hung. Driving it in
automation means sending a real keypress on a PTY; piping keys into a
non-terminal gets "Device not configured (os error 6)". Ctrl+C exits while
selecting, but an in-flight profile transaction deliberately runs to completion;
reporting an abort while Nix still mutates the profile would corrupt state.

---

## Verify before claiming done

Every command below should pass before claiming done. Reproduce them, do not
trust this file.

```sh
. /nix/var/nix/profiles/default/etc/profile.d/nix-daemon.sh

cargo test                                    # 248 unit + 3 integration
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --check
cargo build --release

# Nix packages actually build and the binaries run
nix build .#herdr .#skillshare .#omp --no-link --print-out-paths

# Read-only commands, empty config, no network
XDG_CONFIG_HOME=$(mktemp -d) bash ci/offline-commands.sh ./target/release/synapse

# Lifecycle under a scheduler-minimal environment — this is the one that matters
export XDG_CONFIG_HOME=$(mktemp -d)
for s in fresh-install update rollback uninstall; do
  env -i HOME="$HOME" PATH=/usr/bin:/bin XDG_CONFIG_HOME="$XDG_CONFIG_HOME" \
    SYNAPSE_BIN="$PWD/target/release/synapse" bash ci/lifecycle.sh "$s"
done

bash ci/install-check.sh                      # installer regression harness
node ci/worker-check.mjs                      # worker routing & parity checks
sh -n install.sh && shellcheck -s sh install.sh
```

Do not add a test that cannot fail. Both harnesses here were mutation-checked:
stubbing out the installer's checksum comparison breaks 5 assertions, hardcoding
the wrong target breaks 13. If a new test passes against deliberately broken
code, it is decoration — delete it.

---

## CI

`.github/workflows/ci.yml` owns the single required `CI passed` check. All
jobs run on the self-hosted ARM64 fleet; x86_64 support was dropped, so every
matrix carries only the two native aarch64 legs (macOS + Linux).

| Job | Covers |
|---|---|
| lint | clippy `--all-targets --all-features -D warnings` + `cargo fmt --check` |
| test | build + tests on aarch64 macOS + Linux, asserts arch in `version` output |
| shell-integration | bash/zsh/fish rc generation on aarch64 macOS + Linux |
| nix-flake | flake builds for aarch64-darwin + aarch64-linux, binaries run. **The platform proof.** |
| lifecycle | install/update/rollback/uninstall, needs `nix-flake` |
| coverage (>=75%) | `--fail-under-lines 75`, excludes `tui.rs`/`main.rs`/`build.rs` (need a pty harness) |
| installer | `sh -n`, `shellcheck`, `ci/install-check.sh`, `ci/worker-check.mjs` |

`.github/workflows/release.yml` triggers on `v*` tags. `version` gate fails the
build if the tag disagrees with `Cargo.toml` — a mismatched tag would publish
assets the installer cannot resolve. Both build legs run natively on the
self-hosted ARM64 fleet (`mac-server` labels): `aarch64-apple-darwin` on the
macOS fleet, `aarch64-unknown-linux-gnu` on the Linux fleet. x86_64 support
was dropped after `v1.2.14`. GitHub-hosted runners are deliberately unused:
the hosted pool starved every release ~8h until auto-cancel. Then collect,
checksum (expects exactly 2 tarballs), and publish. `contents: write` is
scoped to the release job only; release notes evaluate `.#herdr.version` via
Nix and read `nix/omp.nix` / `nix/skillshare.nix`.

---

## Release status

**v1.2.14 is the current release** (tagged 2026-11-23): first fully
self-hosted release — all four assets built on the fleet (x86_64 legs
cross-compiled), published with checksums. It is also the last release with
x86_64 assets; x86_64 support was dropped afterwards. Earlier tags ≤ v1.2.13
never published (hosted-runner starvation); the `v1.2.13` tag remains on the
remote with no release. `1.3.0` (`backup` v2 essentials/preview/cross-home
restore and `stack` hardening) remains unreleased on `master` until tagged and
verified through CI/release.

---

## Current scope and deferrals

The working tree implements both the Git-tracked portable stack (`synapse stack`)
and encrypted selective/full OMP backups (`synapse backup` v2):

- Skillshare remains authoritative for skills, agents, and extras in its existing Git repository.
- `synapse stack capture` records all OMP profiles (including settings-only and symlinked dirs),
  active profile, pinned plugin origins or local snapshots, enablement/features, and secret-free
  OMP MCP definitions. `--with-secrets` additionally tracks the referenced MCP values in encrypted
  `secrets.age`; plugin settings remain excluded from Git. `--preview` / `--json` inspects without
  writing.
- First-time `synapse stack restore --remote …` clones only. After review, a second
  `synapse stack restore --trust --with-secrets` restores OMP, local `secrets.env`/`secrets.fish`,
  and `skillshare sync --all`.
- `synapse backup capture` defaults to `essentials` (`omp-profiles`, `mcp`, `skills-agents`,
  `plugins` including settings, `tool-config`), supports optional categories and `--preset full`,
  supports `--preview` / `--json` / `--interactive`, and restores cleanly across different `$HOME`
  paths with safe rebasing while keeping legacy `v1` archives verifiable and restorable.

Still deferred:

1. **Native MCP writers for other clients.** Current capture covers OMP-native user/profile
   `agent/mcp.json`; Claude, Codex, Copilot, Cursor, and OpenCode adapters remain unimplemented.
2. **Native Windows.** WSL2 is supported. Native support requires `install.ps1`, a
   `*-pc-windows-msvc` target, and Task Scheduler.
3. **Supermemory skill indexing.** Depends on broader MCP/tool integration.

Treat the mmap, custom cloud delta-sync, GPU TUI, and Go-rewrite sections in historical plans as
rejected over-engineering. JSON manifests are tiny; Git and Skillshare already provide the needed
transport and conflict model.

Ignore any earlier plan that assigns v1 a Go implementation or a `synapse.io`
install URL. Both are stale: the language is Rust, the host is
`synapse.cosmaxis.com`.

---

## House rules

- Never add AI attribution to commits — no `Co-Authored-By`, no `Made-with`.
  Check `git log -1 --format=%B` before pushing.
- Never commit without the owner's explicit approval. Leave work as unstaged
  changes.
- Never push straight to `master`.
- Fix causes, not symptoms. Grep every caller before changing a shared function;
  one guard in the shared path beats a guard in each caller, and patching only
  the reported path leaves sibling callers broken.
- Reach for stdlib and prebuilt artifacts before new dependencies. Every direct crate must be
  load-bearing.
- Mark deliberate shortcuts `// ponytail:` naming the ceiling and the upgrade
  path, so a later reader can tell intent from ignorance.
