use std::process::Command;

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn git_short_sha() -> Option<String> {
    let output = Command::new("git")
        .args(["rev-parse", "--short=8", "HEAD"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let sha = String::from_utf8(output.stdout).ok()?;
    let trimmed = sha.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn main() {
    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_string());
    let git_sha = non_empty_env("QDX_GIT_SHA")
        .or_else(git_short_sha)
        .unwrap_or_else(|| "unknown".to_string());
    let build_date = non_empty_env("QDX_BUILD_DATE").unwrap_or_default();
    let pubkey_hex = non_empty_env("QDX_RELEASE_PUBKEY_HEX").unwrap_or_default();
    let release_repo =
        non_empty_env("QDX_RELEASE_REPO").unwrap_or_else(|| "raihanlh/qdx".to_string());

    println!("cargo:rustc-env=QDX_TARGET={target}");
    println!("cargo:rustc-env=QDX_GIT_SHA={git_sha}");
    println!("cargo:rustc-env=QDX_BUILD_DATE={build_date}");
    println!("cargo:rustc-env=QDX_RELEASE_PUBKEY_HEX={pubkey_hex}");
    println!("cargo:rustc-env=QDX_RELEASE_REPO={release_repo}");

    println!("cargo:rerun-if-env-changed=QDX_GIT_SHA");
    println!("cargo:rerun-if-env-changed=QDX_BUILD_DATE");
    println!("cargo:rerun-if-env-changed=QDX_RELEASE_PUBKEY_HEX");
    println!("cargo:rerun-if-env-changed=QDX_RELEASE_REPO");

    if std::path::Path::new("../../.git/HEAD").exists() {
        println!("cargo:rerun-if-changed=../../.git/HEAD");
    }
}
