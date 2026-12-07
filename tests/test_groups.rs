//! **测试分组守卫**:`tests/` 下的每个 `*.rs` 都必须属于某个测试二进制。
//!
//! `Cargo.toml` 设了 `autotests = false`,Cargo 不再把 `tests/*.rs` 各自当成一个测试目标:新文件既不是
//! `[[test]]` 的入口、又没被分组根(`api.rs` / `http.rs` / `conformance.rs`)用 `mod` 引入,就永远不会被编译、
//! 也不会跑 —— 而且没有任何报错。这里把它变成一条会红的测试。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// 分组根的名字(= `tests/<名字>.rs` = `cargo test --test <名字>`)。
const GROUP_ROOTS: [&str; 3] = ["api", "http", "conformance"];

/// 认领者里代表「它自己就是 `[[test]]` 入口」的那一个。
const MANIFEST: &str = "Cargo.toml";

fn manifest_directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// `Cargo.toml` 的 `[[test]]` 里登记的入口文件名(不含 `.rs`)。
fn manifest_entries() -> Vec<String> {
    let manifest = fs::read_to_string(manifest_directory().join(MANIFEST)).unwrap();
    let mut entries = Vec::new();
    for line in manifest.lines() {
        let entry = line
            .trim()
            .strip_prefix("path = \"tests/")
            .and_then(|rest| rest.strip_suffix(".rs\""));
        if let Some(name) = entry {
            entries.push(name.to_owned());
        }
    }
    entries
}

/// 分组根里用 `mod <名字>;` 引入的模块名。
fn modules_of(root: &str) -> Vec<String> {
    let path = manifest_directory()
        .join("tests")
        .join(format!("{root}.rs"));
    let source = fs::read_to_string(path).unwrap();
    let mut modules = Vec::new();
    for line in source.lines() {
        let module = line
            .trim()
            .strip_prefix("mod ")
            .and_then(|rest| rest.strip_suffix(';'));
        if let Some(name) = module {
            modules.push(name.to_owned());
        }
    }
    modules
}

/// `tests/` 下所有 `*.rs` 的文件名(不含扩展名),按名字排序。
fn test_files() -> Vec<String> {
    let mut files = Vec::new();
    for entry in fs::read_dir(manifest_directory().join("tests")).unwrap() {
        let path = entry.unwrap().path();
        if is_rust_source(&path) {
            files.push(path.file_stem().unwrap().to_string_lossy().into_owned());
        }
    }
    files.sort();
    files
}

fn is_rust_source(path: &Path) -> bool {
    path.is_file() && path.extension().is_some_and(|extension| extension == "rs")
}

#[test]
fn every_test_file_belongs_to_exactly_one_binary() {
    // 文件名 → 认领它的地方(分组根的文件名,或 Cargo.toml = 它自己就是入口)。
    let mut owners: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for entry in manifest_entries() {
        owners.entry(entry).or_default().push(MANIFEST.to_owned());
    }
    for root in GROUP_ROOTS {
        for module in modules_of(root) {
            owners.entry(module).or_default().push(format!("{root}.rs"));
        }
    }

    for root in GROUP_ROOTS {
        assert_eq!(
            owners.get(root).map(Vec::as_slice),
            Some([MANIFEST.to_owned()].as_slice()),
            "分组根 tests/{root}.rs 应该是 Cargo.toml 里的一个 [[test]] 入口,且不被别的根引入"
        );
    }

    let files = test_files();
    assert!(
        files.len() >= 40,
        "tests/ 下只找到 {} 个 .rs —— 取法坏了?",
        files.len()
    );
    let orphans: Vec<&String> = files
        .iter()
        .filter(|name| !owners.contains_key(*name))
        .collect();
    assert!(
        orphans.is_empty(),
        "这些测试文件不属于任何测试二进制,永远不会被编译、不会跑(在 tests/api.rs / http.rs / conformance.rs \
         里加一行 `mod`,或者在 Cargo.toml 登记一个 [[test]]):\n{orphans:#?}"
    );
    let shared: Vec<String> = owners
        .iter()
        .filter(|(_, claimed_by)| claimed_by.len() > 1)
        .map(|(name, claimed_by)| format!("{name}({})", claimed_by.join(" + ")))
        .collect();
    assert!(
        shared.is_empty(),
        "这些测试文件被登记了不止一次(同一批测试会跑两遍):\n{shared:#?}"
    );
}
