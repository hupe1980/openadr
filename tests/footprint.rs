//! The data model's dependency footprint.
//!
//! A converter that takes `openadr` with default features off inherits this tree, so the README
//! names it and this test holds it. A new crate here is a decision, not an accident: review it, then
//! extend `ALLOWED`.

use std::collections::BTreeSet;
use std::process::Command;

/// Every crate reachable from `--no-default-features`, with or without `std`, on any target.
const ALLOWED: &[&str] = &[
    "arrayvec",
    "itoa",
    "jiff",
    "jiff-core",
    "jiff-static",
    "memchr",
    "num-traits",
    "openadr",
    "portable-atomic",
    "portable-atomic-util",
    "proc-macro2",
    "quote",
    "rust_decimal",
    "rust_decimal_macros",
    "serde",
    "serde_core",
    "serde_derive",
    "serde_json",
    "syn",
    "thiserror",
    "thiserror-impl",
    "unicode-ident",
    "zmij",
];

fn unexpected<'a>(names: impl IntoIterator<Item = &'a str>, allowed: &[&str]) -> Vec<String> {
    let found: BTreeSet<&str> = names.into_iter().collect();
    found
        .into_iter()
        .filter(|name| !allowed.contains(name))
        .map(str::to_owned)
        .collect()
}

fn tree(features: &[&str]) -> String {
    let output = Command::new(env!("CARGO"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["tree", "--locked", "-p", "openadr", "-e", "normal"])
        .args(["--target", "all", "--prefix", "none", "--format", "{p}"])
        .arg("--no-default-features")
        .args(features)
        .output()
        .expect("cargo runs");
    assert!(
        output.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("cargo tree prints UTF-8")
}

#[test]
fn the_data_model_pulls_in_only_the_allowed_crates() {
    let sets: [&[&str]; 4] = [
        &[],
        &["--features", "std"],
        &["--features", "jiff"],
        &["--features", "std,jiff"],
    ];
    for features in sets {
        let tree = tree(features);
        let extra = unexpected(tree.lines().filter_map(|l| l.split(' ').next()), ALLOWED);
        assert!(
            extra.is_empty(),
            "`--no-default-features {}` now depends on {extra:?}. Every converter inherits these; \
             review them, then add them to ALLOWED in tests/footprint.rs and the README.",
            features.join(" ")
        );
    }
}

#[test]
fn a_new_crate_is_named() {
    assert_eq!(
        unexpected(["serde", "tokio", "openadr"], ALLOWED),
        ["tokio"],
        "the check must name the crate it did not expect"
    );
}

/// The crypto side of the footprint: aws-lc-rs everywhere, the hybrid first even where the
/// storage driver builds its own provider, and ring nowhere.
#[test]
fn every_tls_role_is_on_aws_lc_rs_with_the_hybrid_first() {
    for features in [&["--features", "postgres"][..], &["--all-features"][..]] {
        let output = Command::new(env!("CARGO"))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args([
                "tree", "--locked", "-p", "openadr", "-e", "features", "-i", "rustls",
            ])
            .args(["--target", "all", "--no-default-features"])
            .args(features)
            .output()
            .expect("cargo runs");
        let tree = String::from_utf8(output.stdout).expect("cargo tree prints UTF-8");
        for wanted in [r#"feature "aws_lc_rs""#, r#"feature "prefer-post-quantum""#] {
            assert!(tree.contains(wanted), "{features:?}: rustls lacks {wanted}");
        }
        assert!(
            !tree.contains(r#"feature "ring""#),
            "{features:?}: ring is back"
        );
    }
}
