//! Captures build-time metadata for `synapse version`.
//!
//! The git SHA is resolved at compile time; when the source is built outside a
//! git checkout (release tarball, Nix build with a clean source) it degrades to
//! "unknown" rather than failing the build.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Resolve `(git_dir, common_dir)` for a regular `.git/` checkout or a linked
/// worktree whose `.git` is a `gitdir: <path>` file.
fn resolve_git_dirs() -> Option<(PathBuf, PathBuf)> {
    let dot_git = Path::new(".git");
    if dot_git.is_dir() {
        let dir = dot_git.to_path_buf();
        return Some((dir.clone(), dir));
    }
    if dot_git.is_file() {
        println!("cargo:rerun-if-changed=.git");
        let content = fs::read_to_string(dot_git).ok()?;
        let gitdir = content
            .lines()
            .find_map(|line| line.strip_prefix("gitdir:"))?
            .trim();
        if gitdir.is_empty() {
            return None;
        }
        let git_dir = PathBuf::from(gitdir);
        let common_dir = fs::read_to_string(git_dir.join("commondir"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(|rel| {
                let p = PathBuf::from(rel);
                if p.is_absolute() {
                    p
                } else {
                    git_dir.join(p)
                }
            })
            .unwrap_or_else(|| git_dir.clone());
        return Some((git_dir, common_dir));
    }
    None
}

fn main() {
    let sha = Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());

    println!("cargo:rustc-env=SYNAPSE_GIT_SHA={sha}");

    // Rebuild when HEAD moves, the checked-out branch advances, or refs are
    // packed so the embedded SHA does not go stale on incremental commits.
    if let Some((git_dir, common_dir)) = resolve_git_dirs() {
        let head = git_dir.join("HEAD");
        println!("cargo:rerun-if-changed={}", head.display());

        if let Ok(head_contents) = fs::read_to_string(&head) {
            if let Some(ref_rel) = head_contents.trim().strip_prefix("ref:") {
                let ref_rel = ref_rel.trim();
                if !ref_rel.is_empty() {
                    let common_ref = common_dir.join(ref_rel);
                    let local_ref = git_dir.join(ref_rel);
                    if git_dir != common_dir && local_ref.exists() {
                        println!("cargo:rerun-if-changed={}", local_ref.display());
                    } else {
                        println!("cargo:rerun-if-changed={}", common_ref.display());
                    }
                }
            }
        }

        let packed_refs = common_dir.join("packed-refs");
        if packed_refs.exists() {
            println!("cargo:rerun-if-changed={}", packed_refs.display());
        }
    } else {
        println!("cargo:rerun-if-changed=build.rs");
    }
}
