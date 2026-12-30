# Synapse

**Single-command AI harness installer, auto-updater, and portable OMP stack restore.**

Synapse installs and keeps [herdr](https://github.com/herdrdev/herdr),
[omp](https://omp.sh), and [skillshare](https://github.com/runkids/skillshare) up to date on
macOS, Linux, and WSL2. It also captures OMP plugins and MCP definitions into Skillshare's tracked
Git repository so a new machine can restore the same stack. Nix pins package versions; Git carries
portable configuration.

```bash
synapse install              # interactive installer (TUI)
synapse status               # platform, Nix, installed packages
synapse update --all         # update everything
synapse rollback             # revert to the previous versions
synapse auto-update enable   # schedule daily update checks
synapse stack capture --with-secrets       # capture stack plus encrypted MCP values
synapse stack restore --trust --with-secrets  # restore reviewed code/config and prompt once
```

## Why

Setting up an AI coding environment by hand means installing Nix, sourcing packages for each tool,
wiring up shell PATH and completions, and then remembering to check for updates. Doing it on a
second machine means doing it all again, slightly differently.

Synapse makes it one command, pins exact versions via a committed `flake.lock`, and keeps the last
three versions of every package so a bad update is one command to undo.

## Install

### Public bootstrap

The repository and release assets are public (`v1.2.14` is the latest tagged
release). Anonymous bootstrap was verified end to end against published release
assets:

```bash
curl -fsSL https://synapse.cosmaxis.com/install | sh
```

Changes on `master` (including `1.3.0` selective essentials backup and restore
previews) are not released until their matching tag and release workflow publish
assets.

### Manual / developer install (Nix already installed)

If you already have Nix 2.24+ and prefer to manage Synapse through your Nix
profile:

```bash
nix profile install github:Cosmaxis/synapse
synapse install   # open the TUI to install the harness packages
```

`synapse doctor` will tell you if anything is missing or misconfigured.

### Installing Nix

Neither method requires you to install Nix first — the curl bootstrap detects
its absence and gives instructions. If you want to install it yourself, the
Determinate Systems installer is the recommended path:

```bash
curl -fsSL https://install.determinate.systems/nix | sh -s -- install
```

On macOS this creates a dedicated APFS volume and modifies system files; run it
yourself rather than having Synapse do it on your behalf.

## Commands

| Command | Description |
|---------|-------------|
| `synapse install` | Interactive TUI: pick packages, watch progress |
| `synapse status` | Platform, Nix version, installed packages, update status |
| `synapse doctor` | Diagnose missing PATH entries, Nix availability, or broken profile symlinks |
| `synapse list` | Installed packages with versions and install timestamps |
| `synapse update [pkg]` | Update one package |
| `synapse update --all` | Update every installed package |
| `synapse rollback [pkg]` | Revert to the previous version (last 3 retained) |
| `synapse uninstall --all` | Remove packages from management and clean up shell config |
| `synapse log` | Install and update history |
| `synapse setup-shell` | Configure PATH and shell completions |
| `synapse auto-update …` | `enable`, `disable`, `config`, `now`, `status` |
| `synapse stack capture [--with-secrets] [--preview]` | Capture OMP profiles, plugins, MCP definitions, and optionally encrypted MCP values |
| `synapse stack restore --trust [--with-secrets] [--preview]` | Restore reviewed executable stack content; `--remote` bootstraps Skillshare |
| `synapse stack status` | Validate the capture and report missing environment variables |
| `synapse backup capture [--output FILE] [--preset essentials\|full] [--preview]` | Encrypt the selected OMP setup (defaults to `essentials`) into a backup file |
| `synapse backup verify --input FILE [--json]` | Authenticate and inspect an entire backup without restoring |
| `synapse backup restore --input FILE --trust --confirm-stopped [--preview]` | Restore selected categories cleanly (supports cross-home rebasing on v2 archives) |
| `synapse version` | Version, git commit, target triple |

Add `--dry-run` to `setup-shell`, or `--preview` / `--dry-run` (optionally with `--json`) to
`backup capture`, `backup restore`, `stack capture`, and `stack restore`, to inspect planned
changes before anything is written.

## What Gets Installed

| Package | What it is | Source |
|---------|-----------|--------|
| herdr | Terminal multiplexer for coding agents | nixpkgs |
| omp | Oh My Pi coding agent CLI | npm, wrapped with Bun |
| skillshare | Sync AI CLI skills across tools | upstream release binaries |

Managed binaries are rooted in `~/.local/share/synapse/profile`; Synapse adds that profile's
`bin` directory to shell PATH. Install, update, rollback, and uninstall all mutate this dedicated
profile and verify the expected executable exists before changing `state.json`.

## Portable AI Stack

Skillshare remains the source of truth for skills, agents, rules, commands, and other file-based
resources. Synapse stores its portable stack at `.synapse/stack` inside Skillshare's configured
`git_root`; capture never commits or pushes.

On the existing machine:

```bash
synapse stack capture --with-secrets
git -C ~/.config/skillshare add .synapse
git -C ~/.config/skillshare commit -m "Update AI stack"
git -C ~/.config/skillshare push
```

Adjust the Git directory when Skillshare uses `git_root: skills`, `agents`, or `extras`.

On a new machine, configure Git/SSH authentication, install Synapse, and clone the stack source:

```bash
synapse stack restore \
  --remote git@github.com:you/ai-stack.git \
  --git-root root
```

That first command clones only. Review `stack.json` and every `local-plugins/` snapshot: plugin
packages and stdio MCP commands execute as your user. Then apply the reviewed content explicitly:

```bash
synapse stack status
synapse stack restore --trust --with-secrets
```

The restore flow:

- lets Skillshare clone and sync its own skills, agents, and extras;
- pins registry plugins to their installed version;
- preserves full-SHA Git origins, and snapshots dirty or unmanaged local plugins;
- restores every OMP profile's plugin enablement and selected features;
- excludes plugin settings from Git because their arbitrary schema cannot be proven credential-free;
- converts MCP environment values, headers, and supported auth fields to environment references;
- preserves supported credential commands (`gh auth token`, `security`, `pass`, and `op`) without
  `--with-secrets`; the encrypted flow captures their resolved values instead.
- rewrites paths under the old home directory to `${HOME}`.

### Encrypted credential sync

`stack.json` remains secret-free. `synapse stack capture --with-secrets` writes a sibling
`.synapse/stack/secrets.age` containing the portable MCP environment values, headers, supported
auth secrets, and values from supported credential commands. It is an authenticated
age/scrypt passphrase-encrypted file and is safe to commit with `stack.json`.

For automation or legacy passphrases containing tabs or other control characters, pipe the
passphrase from a password manager and add `--passphrase-stdin` to `stack capture --with-secrets`
or `stack restore --with-secrets`. This flag rejects terminal stdin to prevent visible typing.
For a remote restore, clone first with `--remote`, then use the flag on the separate trusted
restore; it cannot be combined with `--remote`. Never put the passphrase itself in a command
argument or shell history.

The passphrase is never written to Git, a command line, or Synapse state. On the target machine,
`synapse stack restore --trust --with-secrets` prompts once, decrypts the tracked snapshot, and
writes `${XDG_CONFIG_HOME:-~/.config}/synapse/secrets.env` (for bash/zsh) and sibling
`secrets.fish` (for fish) with mode `0600`. Synapse-managed bash, zsh, and fish startup blocks
source those local files; start a new shell before using OMP.
Cryptographic protection necessarily requires that one passphrase entry (or a future hardware/key
identity) on a new machine.

A normal `synapse stack capture` preserves an existing `secrets.age`; use `--with-secrets` whenever
the source credential values changed.

Plugin settings remain excluded from Git. They have an arbitrary schema and may contain executable or
unknown credential formats; encrypted MCP synchronization does not make them portable.

Capture also rejects likely secret files (`.env`, private keys, credential JSON, package-manager
auth files) in local plugin snapshots, but snapshots are source archives—not a general-purpose
secret scanner. Review them before committing. Unsupported MCP fields, unpinned registry state,
escaping symlinks, and unlocked local dependencies fail capture.

MCP capture currently covers OMP-native user/profile files (`agent/mcp.json`). Skillshare covers
cross-tool skills and agents; native MCP writers for other AI clients are not implemented.

## OMP Backup & Recovery

`synapse backup` creates encrypted, authenticated archives for migrating to a clean machine or
taking a full-state snapshot. By default (`--preset essentials`), `backup capture` records your
working OMP setup without bloating the archive or silently collecting secrets:

- **Essentials (default):** `omp-profiles` (profiles, settings, active-profile choice), `mcp`
  (secret-free MCP definitions and enablement), `skills-agents` (Skillshare config, skills,
  agents, extras), `plugins` (plugin lockfiles, settings, pinned sources/versions, local plugins),
  and `tool-config` (portable Synapse config and recorded tool version manifest — never overwriting
  target `state.json`).
- **Optional categories:** `conversations` (sessions together with linked blobs/attachments),
  `memories`, `browser`, `caches`, and `credentials` (`~/.ssh`, `~/.config/gh`, `.env`, shell rc
  files, macOS Keychains). Pass `--preset full` to include everything, or mix with
  `--include-category`, `--exclude-category`, `--categories`, `--profile`, `--with-secrets`,
  `--without-secrets`, and `--interactive`.

Known ephemeral OMP runtime sockets, per-profile browser singleton locks, and SSH-agent sockets are
omitted across all presets. Neither preset is a whole-machine backup or a full OS Keychain
migration.

Before writing or restoring anything, preview selected and excluded categories, estimated
uncompressed source size (distinct from final encrypted archive size), file collisions, required
external executables, non-migratable paths, and items needing reauthentication:

```bash
synapse backup capture --preview
synapse backup capture --output /Volumes/Backup/omp.age --confirm-stopped
synapse backup capture --output /Volumes/Backup/full.age --preset full --with-secrets --confirm-stopped
synapse backup verify --input /Volumes/Backup/omp.age
```

For automation, `backup capture`, `verify`, and `restore` accept `--passphrase-stdin` when a
password manager supplies the passphrase through a pipe (plus `--json` for structured output).
Verification and restore normally limit scrypt to about 256 MiB of memory; `--allow-high-memory`
permits up to about 4 GiB when needed on trusted archives.

On a reset or new machine — **including a different `$HOME` path** for v2 archives — preview first,
then restore with `--trust` and `--confirm-stopped` (and `--with-secrets` if you opted in to
encrypted MCP credentials):

```bash
synapse backup restore --input /Volumes/Backup/omp.age --preview
synapse backup restore --input /Volumes/Backup/omp.age --trust --force --confirm-stopped --with-secrets
synapse setup-shell
```

v2 restore safely rebases intra-home paths across `$HOME` boundaries, flags any external paths or
missing executables that cannot be migrated automatically, preserves existing target `state.json`,
and lists any omitted credentials, provider sessions, or hardware keys requiring reauthentication.
Legacy `v1` full archives remain verifiable, previewable (labeling unrecognized roots as
`unknown`), and restorable on the original `$HOME`. Keychains remain skipped by default unless
`--restore-keychain` is passed while the original account is logged out.

## Auto-Update

```bash
synapse auto-update enable    # register a scheduled update
synapse auto-update status    # is it actually registered?
synapse auto-update config    # edit the schedule in $EDITOR
synapse auto-update now       # run one immediately
synapse auto-update disable   # unregister
```

Scheduling uses whatever the platform provides:

| Platform | Mechanism |
|----------|-----------|
| macOS | launchd agent (`~/Library/LaunchAgents/`) |
| Linux with systemd | systemd user timer (`~/.config/systemd/user/`) |
| WSL2 / no systemd | cron |

Configuration lives in `~/.config/synapse/auto-update.yaml`:

```yaml
enabled: true
check_interval: 1d
install_interval: 7d
notify: true
preferred_time: "02:00"
max_duration: 30m
```

Scheduled runs take the same lock as interactive ones, so an update can never collide with an
install you started yourself.

Package operations use `github:Cosmaxis/synapse` by default, independent of the current
directory. Developers may opt into a reviewed local checkout with `SYNAPSE_FLAKE_DIR`.
Packages are installed into the dedicated Nix profile rather than an unrooted `nix build` result.
The public repository makes the default flake anonymously resolvable.

## How State Works

Synapse tracks what it installed in `~/.config/synapse/state.json`:

- Every write is atomic (temp file + rename), so an interrupted update cannot corrupt it.
- A PID lock at `~/.config/synapse/.lock` prevents concurrent installs. Stale locks from a crashed
  process are detected and cleared automatically.
- The last **3** versions of each package are retained as rollback targets.

Rollback repoints the dedicated profile to the exact recorded Nix store path. Older profile
generations keep those paths rooted; if profile history was explicitly removed, rollback fails
instead of silently rebuilding a different version.

## Shell Integration

`synapse setup-shell` configures bash, zsh, and fish — whichever you actually use. Everything it
writes is wrapped in a marker block:

```bash
# >>> synapse >>>
...managed lines...
# <<< synapse <<<
```

Re-running replaces that block in place rather than appending a second copy, so your PATH never
accumulates duplicates. The block exposes `~/.local/share/synapse/profile/bin` plus the user's Nix
profile. Nothing outside the markers is modified, and `synapse uninstall` removes the block once
no managed packages remain.

## Platform Support

| Platform | Status |
|----------|--------|
| macOS aarch64 (Apple Silicon) | Supported |
| macOS x86_64 (Intel) | Supported through v1.2.14; newer releases are ARM64 only |
| Linux x86_64 | Supported through v1.2.14; newer releases are ARM64 only |
| Linux aarch64 | Supported |
| Windows WSL2 | ARM64 only (cron fallback for auto-update) |
| Windows native | Not supported |

## Requirements

- Nix 2.24+ with flakes enabled
- bash, zsh, or fish
- macOS 13+, or Linux with glibc 2.31+
- Rust 1.88+ when building Synapse from source

## Development

```bash
cargo build --release
cargo test
cargo clippy --all-targets --all-features -- -D warnings

nix build .#synapse       # build via the flake
nix build .#harness       # build every managed package
nix develop               # dev shell with the full toolchain
```

CI runs tests, clippy, shell integration, and flake builds on GitHub-hosted macOS and Linux
ARM64 runners on every pull request.

## License

MIT
