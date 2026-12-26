mod commands;
mod nix;
mod omp;
mod platform;
mod secrets;
mod shell;
mod state;
#[cfg(test)]
mod test_utils;
mod tui;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "synapse")]
#[command(version, about = "AI harness installer and auto-updater", long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Show platform, Nix version, installed packages, and update status
    Status,
    /// Diagnose issues (missing PATH, Nix, or broken profile symlinks)
    Doctor,
    /// List all managed packages with versions and install timestamps
    List,
    /// Update a package or all packages
    Update {
        /// Package name to update; omit to update all
        package: Option<String>,
        /// Update all installed packages
        #[arg(long)]
        all: bool,
    },
    /// Show recent install and update history
    Log,
    /// Show Synapse version and build info
    Version,
    /// Interactive installer (TUI)
    Install,
    /// Configure PATH and shell completions
    SetupShell {
        /// Show what would change without writing anything
        #[arg(long)]
        dry_run: bool,
    },
    /// Revert a package, or all packages, to the previous version
    Rollback {
        /// Package to roll back; omit to roll back everything
        package: Option<String>,
    },
    /// Remove packages from Synapse management
    Uninstall {
        /// Package to remove; omit with --all to remove everything
        package: Option<String>,
        /// Remove all managed packages
        #[arg(long)]
        all: bool,
    },
    /// Capture, restore, and inspect portable AI stack state
    #[command(subcommand)]
    Stack(StackCommands),
    /// Create, verify, and restore encrypted OMP backups
    #[command(subcommand)]
    Backup(BackupCommands),
    /// Manage the auto-update scheduler
    #[command(subcommand)]
    AutoUpdate(AutoUpdateCommands),
}

#[derive(Subcommand)]
enum StackCommands {
    /// Capture OMP plugins/MCP and Skillshare's Git source
    Capture {
        /// Tracked output directory; defaults inside Skillshare's Git root
        #[arg(long, value_name = "DIR")]
        output: Option<PathBuf>,
        /// Encrypt portable MCP environment values into tracked secrets.age
        #[arg(long)]
        with_secrets: bool,
        /// Read the passphrase from a pipe or file
        #[arg(long, requires = "with_secrets")]
        passphrase_stdin: bool,
        /// Preview what would be captured without writing files or prompting for secrets
        #[arg(long, visible_alias = "dry-run")]
        preview: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Restore a captured stack
    Restore {
        /// Captured stack directory; defaults inside Skillshare's Git root
        #[arg(long, value_name = "DIR")]
        input: Option<PathBuf>,
        /// Skillshare Git remote to clone before restoring on a new machine
        #[arg(long, value_name = "URL")]
        remote: Option<String>,
        /// Skillshare Git scope used with --remote
        #[arg(long, default_value = "root", value_name = "SCOPE")]
        git_root: String,
        /// Confirm that plugins and MCP commands in the stack may execute code
        #[arg(long)]
        trust: bool,
        /// Replace conflicting MCP server definitions
        #[arg(long)]
        force: bool,
        /// Decrypt tracked secrets.age into local shell environment
        #[arg(long)]
        with_secrets: bool,
        /// Read the passphrase from a pipe or file after remote bootstrap
        #[arg(long, requires = "with_secrets", conflicts_with = "remote")]
        passphrase_stdin: bool,
        /// Preview what would be restored without modifying files or running plugins
        #[arg(long, visible_alias = "dry-run")]
        preview: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Inspect a captured stack and missing environment variables
    Status {
        /// Captured stack directory; defaults inside Skillshare's Git root
        #[arg(long, value_name = "DIR")]
        input: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum BackupCommands {
    /// Back up selected OMP setup (defaults to essentials) into an encrypted archive
    Capture {
        /// Destination outside the files being backed up (optional with --preview)
        #[arg(long, value_name = "FILE", required_unless_present = "preview")]
        output: Option<PathBuf>,
        /// Backup preset (essentials or full)
        #[arg(long, value_enum, default_value_t = commands::backup::BackupPreset::Essentials)]
        preset: commands::backup::BackupPreset,
        /// Add an optional or specific category to the selected preset (repeatable or comma-separated)
        #[arg(long, value_enum, value_name = "CATEGORY", value_delimiter = ',')]
        include_category: Vec<commands::backup::BackupCategory>,
        /// Exclude a category from the selected preset (repeatable or comma-separated)
        #[arg(long, value_enum, value_name = "CATEGORY", value_delimiter = ',')]
        exclude_category: Vec<commands::backup::BackupCategory>,
        /// Replace preset selection with an explicit list of categories
        #[arg(long, value_enum, value_name = "CATEGORY", value_delimiter = ',')]
        categories: Option<Vec<commands::backup::BackupCategory>>,
        /// Capture only the named OMP profile(s) (repeatable or comma-separated)
        #[arg(long, value_name = "NAME", value_delimiter = ',')]
        profile: Vec<String>,
        /// Explicitly include encrypted MCP credentials in the backup archive
        #[arg(long, conflicts_with = "without_secrets")]
        with_secrets: bool,
        /// Explicitly omit encrypted MCP credentials (even with --preset full)
        #[arg(long, conflicts_with = "with_secrets")]
        without_secrets: bool,
        /// Additional file or directory under HOME; may be repeated
        #[arg(long, value_name = "PATH")]
        include: Vec<PathBuf>,
        /// Preview categories, estimated sizes, exclusions, and warnings without writing
        #[arg(long, visible_alias = "dry-run")]
        preview: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
        /// Interactively choose categories before capturing on a TTY
        #[arg(short = 'i', long, conflicts_with = "preview")]
        interactive: bool,
        /// Confirm OMP and other applications using its state are stopped
        #[arg(long)]
        confirm_stopped: bool,
        /// Read the passphrase from a pipe or file without confirmation
        #[arg(long)]
        passphrase_stdin: bool,
    },
    /// Check the entire encrypted backup without restoring it
    Verify {
        /// Encrypted backup file
        #[arg(long, value_name = "FILE")]
        input: PathBuf,
        /// Read the passphrase from a pipe or file
        #[arg(long)]
        passphrase_stdin: bool,
        /// Allow decryption to use about 4 GiB of memory
        #[arg(long)]
        allow_high_memory: bool,
        /// Emit machine-readable JSON verification summary
        #[arg(long)]
        json: bool,
    },
    /// Restore an encrypted backup (supports clean-machine cross-home restore for v2 archives)
    Restore {
        /// Encrypted backup file
        #[arg(long, value_name = "FILE")]
        input: PathBuf,
        /// Restore only categories belonging to a preset (essentials or full)
        #[arg(long, value_enum, value_name = "PRESET")]
        preset: Option<commands::backup::BackupPreset>,
        /// Include an available category during selective restore
        #[arg(long, value_enum, value_name = "CATEGORY", value_delimiter = ',')]
        include_category: Vec<commands::backup::BackupCategory>,
        /// Exclude an available category during selective restore
        #[arg(long, value_enum, value_name = "CATEGORY", value_delimiter = ',')]
        exclude_category: Vec<commands::backup::BackupCategory>,
        /// Restore only the specified available categories
        #[arg(long, value_enum, value_name = "CATEGORY", value_delimiter = ',')]
        categories: Option<Vec<commands::backup::BackupCategory>>,
        /// Restore only the named OMP profile(s)
        #[arg(long, value_name = "NAME", value_delimiter = ',')]
        profile: Vec<String>,
        /// Restore encrypted MCP credentials into local secrets.env / secrets.fish
        #[arg(long)]
        with_secrets: bool,
        /// Preview available categories, collisions, dependencies, and reauth items without writing
        #[arg(long, visible_alias = "dry-run")]
        preview: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
        /// Interactively choose categories before restoring on a TTY
        #[arg(short = 'i', long, conflicts_with = "preview")]
        interactive: bool,
        /// Confirm that the backup and its executable configuration are trusted
        #[arg(long)]
        trust: bool,
        /// Move existing paths aside before restoring
        #[arg(long)]
        force: bool,
        /// Confirm OMP and other applications using its state are stopped
        #[arg(long)]
        confirm_stopped: bool,
        /// Restore macOS Keychains only while the original account is logged out
        #[arg(long)]
        restore_keychain: bool,
        /// Read the passphrase from a pipe or file
        #[arg(long)]
        passphrase_stdin: bool,
        /// Allow decryption to use about 4 GiB of memory
        #[arg(long)]
        allow_high_memory: bool,
    },
}

#[derive(Subcommand)]
enum AutoUpdateCommands {
    /// Install and register the scheduler (launchd/systemd/cron)
    Enable,
    /// Unload and remove the scheduler unit
    Disable,
    /// Open the auto-update config in $EDITOR
    Config,
    /// Run an update immediately (acquires the state lock)
    Now,
    /// Show scheduler registration status and config
    Status,
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        None => {
            use clap::CommandFactory;
            Cli::command().print_help().ok();
            Ok(())
        }
        Some(Commands::Status) => commands::status::run(),
        Some(Commands::Doctor) => commands::doctor::run(),
        Some(Commands::List) => commands::list::run(),
        Some(Commands::Update { package, all }) => commands::update::run(package.as_deref(), all),
        Some(Commands::Log) => commands::log::run(),
        Some(Commands::Version) => commands::version::run(),
        Some(Commands::Install) => tui::run(&commands::update::locate_flake_dir()),
        Some(Commands::SetupShell { dry_run }) => commands::setup::run(dry_run),
        Some(Commands::Rollback { package }) => commands::rollback::run(package.as_deref()),
        Some(Commands::Uninstall { package, all }) => {
            commands::uninstall::run(package.as_deref(), all)
        }
        Some(Commands::Backup(sub)) => match sub {
            BackupCommands::Capture {
                output,
                preset,
                include_category,
                exclude_category,
                categories,
                profile,
                with_secrets,
                without_secrets,
                include,
                preview,
                json,
                interactive,
                confirm_stopped,
                passphrase_stdin,
            } => commands::backup::capture_with_options(
                output.as_deref(),
                &commands::backup::CaptureOptions {
                    output: output.clone(),
                    preset,
                    include_categories: include_category,
                    exclude_categories: exclude_category,
                    only_categories: categories,
                    profiles: profile,
                    with_secrets,
                    without_secrets,
                    include_paths: include,
                    preview,
                    json,
                    interactive,
                    confirm_stopped,
                    passphrase_stdin,
                },
            ),
            BackupCommands::Verify {
                input,
                passphrase_stdin,
                allow_high_memory,
                json,
            } => commands::backup::verify_with_options(
                &input,
                &commands::backup::VerifyOptions {
                    passphrase_stdin,
                    allow_high_memory,
                    json,
                },
            ),
            BackupCommands::Restore {
                input,
                preset,
                include_category,
                exclude_category,
                categories,
                profile,
                with_secrets,
                preview,
                json,
                interactive,
                trust,
                force,
                confirm_stopped,
                restore_keychain,
                passphrase_stdin,
                allow_high_memory,
            } => commands::backup::restore_with_options(
                &input,
                &commands::backup::RestoreOptions {
                    preset,
                    include_categories: include_category,
                    exclude_categories: exclude_category,
                    only_categories: categories,
                    profiles: profile,
                    with_secrets,
                    preview,
                    json,
                    interactive,
                    trust,
                    force,
                    confirm_stopped,
                    restore_keychain,
                    passphrase_stdin,
                    allow_high_memory,
                },
            ),
        },
        Some(Commands::Stack(sub)) => match sub {
            StackCommands::Capture {
                output,
                with_secrets,
                passphrase_stdin,
                preview,
                json,
            } => commands::stack::capture_with_options(&commands::stack::StackCaptureOptions {
                output: output.as_deref(),
                with_secrets,
                passphrase_stdin,
                preview,
                json,
            }),
            StackCommands::Restore {
                input,
                remote,
                git_root,
                trust,
                force,
                with_secrets,
                passphrase_stdin,
                preview,
                json,
            } => commands::stack::restore_with_options(&commands::stack::StackRestoreOptions {
                input: input.as_deref(),
                remote: remote.as_deref(),
                git_root: &git_root,
                trust,
                force,
                with_secrets,
                passphrase_stdin,
                preview,
                json,
            }),
            StackCommands::Status { input } => commands::stack::status(input.as_deref()),
        },
        Some(Commands::AutoUpdate(sub)) => match sub {
            AutoUpdateCommands::Enable => commands::auto_update::enable(),
            AutoUpdateCommands::Disable => commands::auto_update::disable(),
            AutoUpdateCommands::Config => commands::auto_update::open_config(),
            AutoUpdateCommands::Now => commands::auto_update::run_now(),
            AutoUpdateCommands::Status => commands::auto_update::show_status(),
        },
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod cli_tests {
    use super::Cli;
    use crate::commands::backup::{BackupCategory, BackupPreset};
    use clap::{error::ErrorKind, Parser};

    #[test]
    fn piped_stack_passphrase_cannot_reach_remote_bootstrap() {
        let error = Cli::try_parse_from([
            "synapse",
            "stack",
            "restore",
            "--remote",
            "https://example.com/stack.git",
            "--with-secrets",
            "--passphrase-stdin",
        ])
        .err()
        .unwrap();
        assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
        assert!(Cli::try_parse_from([
            "synapse",
            "stack",
            "restore",
            "--input",
            "/tmp/stack",
            "--trust",
            "--with-secrets",
            "--passphrase-stdin",
        ])
        .is_ok());
    }

    #[test]
    fn backup_capture_defaults_to_essentials_and_allows_preview_without_output() {
        let cli = Cli::try_parse_from(["synapse", "backup", "capture", "--preview", "--json"])
            .expect("preview should not require --output");
        match cli.command {
            Some(super::Commands::Backup(super::BackupCommands::Capture {
                output,
                preset,
                preview,
                json,
                ..
            })) => {
                assert!(output.is_none());
                assert_eq!(preset, BackupPreset::Essentials);
                assert!(preview);
                assert!(json);
            }
            _ => panic!("expected backup capture command"),
        }

        let err = Cli::try_parse_from(["synapse", "backup", "capture"])
            .err()
            .unwrap();
        assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn backup_capture_and_restore_parse_categories_and_profiles() {
        let cli = Cli::try_parse_from([
            "synapse",
            "backup",
            "capture",
            "--output",
            "/tmp/b.age",
            "--preset",
            "essentials",
            "--include-category",
            "conversations,memories",
            "--exclude-category",
            "tool-config",
            "--profile",
            "default,work",
            "--with-secrets",
        ])
        .unwrap();
        match cli.command {
            Some(super::Commands::Backup(super::BackupCommands::Capture {
                preset,
                include_category,
                exclude_category,
                profile,
                with_secrets,
                ..
            })) => {
                assert_eq!(preset, BackupPreset::Essentials);
                assert_eq!(
                    include_category,
                    vec![BackupCategory::Conversations, BackupCategory::Memories]
                );
                assert_eq!(exclude_category, vec![BackupCategory::ToolConfig]);
                assert_eq!(profile, vec!["default".to_string(), "work".to_string()]);
                assert!(with_secrets);
            }
            _ => panic!("expected backup capture command"),
        }

        let conflict = Cli::try_parse_from([
            "synapse",
            "backup",
            "capture",
            "--output",
            "/tmp/b.age",
            "--with-secrets",
            "--without-secrets",
        ])
        .err()
        .unwrap();
        assert_eq!(conflict.kind(), ErrorKind::ArgumentConflict);

        assert!(Cli::try_parse_from([
            "synapse",
            "backup",
            "restore",
            "--input",
            "/tmp/b.age",
            "--categories",
            "omp-profiles,mcp",
            "--dry-run",
            "--json",
        ])
        .is_ok());

        assert!(
            Cli::try_parse_from(["synapse", "stack", "capture", "--dry-run", "--json",]).is_ok()
        );
    }
}
