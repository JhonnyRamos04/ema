//! Embeds Windows VERSIONINFO metadata, UAC administrator manifest, and optional
//! compile-time `GEMINI_API_KEY` / `VT_API_KEY` (read from env, `.env`, or `.key` files — never tracked in git).
//! Uses `zig rc` when cross-compiling with zigbuild, falling back to `embed-manifest`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn parse_dotenv_key(content: &str, key_name: &str) -> Option<String> {
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k.trim() != key_name {
            continue;
        }
        let val = v
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .trim()
            .to_string();
        if !val.is_empty() {
            return Some(val);
        }
    }
    None
}

fn read_trimmed_file(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn resolve_build_key(manifest_dir: &Path, env_name: &str, keyfile_name: &str) -> Option<String> {
    if let Ok(val) = std::env::var(env_name) {
        let trimmed = val.trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }

    let dotenv_candidates = [manifest_dir.join(".env"), manifest_dir.join("..").join(".env")];
    for path in &dotenv_candidates {
        if let Ok(content) = fs::read_to_string(path) {
            if let Some(key) = parse_dotenv_key(&content, env_name) {
                return Some(key);
            }
        }
    }

    let keyfile_candidates = [
        manifest_dir.join(keyfile_name),
        manifest_dir.join("..").join(keyfile_name),
    ];
    for path in &keyfile_candidates {
        if let Some(key) = read_trimmed_file(path) {
            return Some(key);
        }
    }

    None
}

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=resources/app.rc");
    println!("cargo:rerun-if-changed=resources/app.manifest");
    println!("cargo:rerun-if-env-changed=GEMINI_API_KEY");
    println!("cargo:rerun-if-env-changed=VT_API_KEY");
    println!("cargo:rerun-if-changed=.env");
    println!("cargo:rerun-if-changed=../.env");
    println!("cargo:rerun-if-changed=gemini.key");
    println!("cargo:rerun-if-changed=../gemini.key");
    println!("cargo:rerun-if-changed=virustotal.key");
    println!("cargo:rerun-if-changed=../virustotal.key");

    if let Some(key) = resolve_build_key(&manifest_dir, "GEMINI_API_KEY", "gemini.key") {
        println!("cargo:rustc-env=EMA_EMBEDDED_GEMINI_KEY={key}");
    }
    if let Some(key) = resolve_build_key(&manifest_dir, "VT_API_KEY", "virustotal.key") {
        println!("cargo:rustc-env=EMA_EMBEDDED_VT_KEY={key}");
    }

    if std::env::var_os("CARGO_CFG_WINDOWS").is_none() {
        return;
    }

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let rc_path = manifest_dir.join("resources").join("app.rc");
    let res_path = out_dir.join("app.res");

    let zig_ok = Command::new("zig")
        .arg("rc")
        .arg("--")
        .arg(&rc_path)
        .arg(&res_path)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if zig_ok && res_path.exists() {
        println!("cargo:rustc-link-arg-bins={}", res_path.display());
    } else {
        use embed_manifest::manifest::ExecutionLevel;
        use embed_manifest::{embed_manifest, new_manifest};

        embed_manifest(
            new_manifest("OptimizerTUI")
                .requested_execution_level(ExecutionLevel::RequireAdministrator),
        )
        .expect("unable to embed Windows manifest");
    }
}
