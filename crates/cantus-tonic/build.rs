//! Build script for `cantus-tonic`: stamps monotonic 4-part build numbers and short git SHA.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn find_git_dir(start: &Path) -> Option<PathBuf> {
    let mut current = Some(start);
    while let Some(dir) = current {
        let candidate = dir.join(".git");
        if candidate.is_dir() {
            return Some(candidate);
        }
        current = dir.parent();
    }
    None
}

fn emit_git_rerun_hints(git_dir: &Path) {
    let head_path = git_dir.join("HEAD");
    if !head_path.exists() {
        return;
    }
    println!("cargo::rerun-if-changed={}", head_path.display());

    if let Ok(head_contents) = fs::read_to_string(&head_path) {
        let trimmed = head_contents.trim();
        if let Some(rel_ref) = trimmed.strip_prefix("ref: ") {
            let ref_path = git_dir.join(rel_ref.trim());
            if ref_path.exists() {
                println!("cargo::rerun-if-changed={}", ref_path.display());
            }
        }
    }
}

fn run_git(repo_dir: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(repo_dir)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn resolve_build_number(repo_dir: &Path) -> u64 {
    for key in ["CANTUS_BUILD_NUMBER", "GITHUB_RUN_NUMBER"] {
        if let Ok(val) = env::var(key)
            && let Ok(parsed) = val.trim().parse::<u64>()
        {
            return parsed;
        }
    }
    if let Some(count) = run_git(repo_dir, &["rev-list", "--count", "HEAD"])
        && let Ok(parsed) = count.parse::<u64>()
    {
        return parsed;
    }
    0
}

fn resolve_git_sha(repo_dir: &Path) -> String {
    for key in ["CANTUS_GIT_SHA", "GITHUB_SHA"] {
        if let Ok(val) = env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.chars().take(12).collect();
            }
        }
    }
    run_git(repo_dir, &["rev-parse", "--short=12", "HEAD"]).unwrap_or_else(|| "dev".to_owned())
}

fn strip_semver_suffix(version: &str) -> &str {
    let without_meta = version.split('+').next().unwrap_or(version);
    without_meta.split('-').next().unwrap_or(without_meta)
}

fn main() {
    println!("cargo::rerun-if-env-changed=CANTUS_BUILD_NUMBER");
    println!("cargo::rerun-if-env-changed=GITHUB_RUN_NUMBER");
    println!("cargo::rerun-if-env-changed=CANTUS_GIT_SHA");
    println!("cargo::rerun-if-env-changed=GITHUB_SHA");

    let manifest_dir =
        env::var_os("CARGO_MANIFEST_DIR").map_or_else(|| PathBuf::from("."), PathBuf::from);
    let repo_dir = find_git_dir(&manifest_dir)
        .and_then(|git_dir| {
            emit_git_rerun_hints(&git_dir);
            git_dir.parent().map(Path::to_path_buf)
        })
        .unwrap_or(manifest_dir);

    let pkg_version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_owned());
    let core_triplet = strip_semver_suffix(&pkg_version);
    let build_number = resolve_build_number(&repo_dir);
    let git_sha = resolve_git_sha(&repo_dir);

    let four_part = format!("{core_triplet}.{build_number}");
    let informational = format!("{pkg_version}+{build_number}.{git_sha}");

    println!("cargo::rustc-env=CANTUS_BUILD_NUMBER={build_number}");
    println!("cargo::rustc-env=CANTUS_GIT_SHA={git_sha}");
    println!("cargo::rustc-env=CANTUS_FOUR_PART={four_part}");
    println!("cargo::rustc-env=CANTUS_INFO_VERSION={informational}");
}
