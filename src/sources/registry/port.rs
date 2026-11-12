//! Nocturne の crate の差分（Nocturne の ports/rust/README.md の「crate の差分」）。
//!
//! cargo のプログラムの隣のフォルダー `crates` の `<名>-<版>` は、crates.io の crate に Nocturne の道を足すもの：
//! 展開した crate の上に写すファイルと、頭の `.nocturne-port`（差分の身元、消すファイル、依存の target の書き換え）。
//! crate は Cargo.lock の checksum で crates.io のものと確かめてから展開し、その後に差分を当てる。lock に書く crate は
//! 上流のままなので `--locked` が通る。
//!
//! 依存の辺を target で選ぶのは index の要約（`Resolve` の `Dependency`）で、展開した `Cargo.toml` ではない。だから
//! 差分の依存の変更は、index の行を要約にする時に当てる：もうある依存の target の書き換えと、Nocturne の道が使う依存
//! （C ライブラリーの結び `libc` など）の追加。足した依存は解決と組みに効き、lock には書かない（`is_added`、
//! resolver/encode.rs）：lock は上流の crate の辺のままで、足した依存が指す crate は lock がもう持つものになる。lock に
//! 無い crate を指せば lock が変わり、`--locked` が断る。差分は Nocturne の ports/rust/build.py が作る。

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use anyhow::Context as _;
use cargo_util::paths;
use cargo_util_schemas::index::RegistryDependency;
use semver::Version;
use serde::Deserialize;
use std::borrow::Cow;

use cargo_platform::Platform;

use crate::util::CargoResult;
use crate::workspace::{Dependency, SourceId};

/// 差分のフォルダーの頭の文書。
const META: &str = ".nocturne-port";

/// 一つの crate の差分。
#[derive(Deserialize)]
pub struct Port {
    /// 差分の中身の身元（写すファイルと消すファイルと書き換えの digest）。展開の `.cargo-ok` に残し、違えば展開し直す。
    pub id: String,
    /// crate から消すファイル（crate の中の `/` で区切った道）。
    #[serde(default)]
    removed: Vec<String>,
    /// 依存の target の書き換え。
    #[serde(default)]
    deps: Vec<Retarget>,
    /// 足す依存。
    #[serde(default)]
    adds: Vec<Addition>,
    #[serde(skip)]
    dir: PathBuf,
}

/// index の依存の一つ（toml の鍵の名、種類、target）の target を替える。
#[derive(Deserialize)]
struct Retarget {
    name: String,
    /// "normal"、"build"、"dev"。
    kind: String,
    from: Option<String>,
    to: Option<String>,
}

/// 足す依存（index の依存の欄）。
#[derive(Deserialize)]
struct Addition {
    name: String,
    /// "normal"、"build"、"dev"。
    kind: String,
    target: Option<String>,
    req: String,
    #[serde(default)]
    features: Vec<String>,
    #[serde(default)]
    optional: bool,
    #[serde(default = "default_features")]
    default_features: bool,
    package: Option<String>,
}

fn default_features() -> bool {
    true
}

/// `<名>-<版>` から差分のフォルダー。cargo のプログラムの隣に `crates` が無ければ空。
fn ports() -> &'static HashMap<String, PathBuf> {
    static PORTS: OnceLock<HashMap<String, PathBuf>> = OnceLock::new();
    PORTS.get_or_init(|| {
        let Some(root) = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|dir| dir.join("crates")))
        else {
            return HashMap::new();
        };
        let Ok(entries) = fs::read_dir(&root) else {
            return HashMap::new();
        };
        entries
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.path().join(META).is_file())
            .filter_map(|entry| Some((entry.file_name().into_string().ok()?, entry.path())))
            .collect()
    })
}

/// crates.io の `name` の `version` の差分。
pub fn find(source_id: SourceId, name: &str, version: &Version) -> CargoResult<Option<Port>> {
    if !source_id.is_crates_io() {
        return Ok(None);
    }
    let Some(dir) = ports().get(&format!("{name}-{version}")) else {
        return Ok(None);
    };
    let meta = dir.join(META);
    let text = fs::read_to_string(&meta).with_context(|| format!("failed to read `{}`", meta.display()))?;
    let mut port: Port =
        serde_json::from_str(&text).with_context(|| format!("failed to parse `{}`", meta.display()))?;
    port.dir = dir.clone();
    Ok(Some(port))
}

impl Port {
    /// index の行の依存に target の書き換えを当てる。書き換えの元が index に一つだけ無ければ誤り（差分が古い）。
    pub fn retarget(&self, deps: &mut [RegistryDependency<'_>]) -> CargoResult<()> {
        for change in &self.deps {
            let mut matching = deps.iter_mut().filter(|dep| {
                dep.name == change.name.as_str()
                    && dep.kind.as_deref().unwrap_or("normal") == change.kind
                    && dep.target.as_deref() == change.from.as_deref()
            });
            let (Some(dep), None) = (matching.next(), matching.next()) else {
                anyhow::bail!(
                    "the Nocturne port `{}` retargets the {} dependency `{}` from {:?}, which the index does not have once",
                    self.dir.display(),
                    change.kind,
                    change.name,
                    change.from
                );
            };
            dep.target = change.to.clone().map(Cow::Owned);
        }
        Ok(())
    }

    /// index の行の依存に足す依存を加える。
    pub fn add(&self, deps: &mut Vec<RegistryDependency<'_>>) {
        deps.extend(self.adds.iter().map(|add| RegistryDependency {
            name: Cow::Owned(add.name.clone()),
            req: Cow::Owned(add.req.clone()),
            features: add.features.iter().cloned().map(Cow::Owned).collect(),
            optional: add.optional,
            default_features: add.default_features,
            target: add.target.clone().map(Cow::Owned),
            kind: Some(Cow::Owned(add.kind.clone())),
            registry: None,
            package: add.package.clone().map(Cow::Owned),
            public: None,
            artifact: None,
            bindep_target: None,
            lib: false,
        }));
    }

    /// `dep` は差分が足した依存か（lock に書かない）。
    pub fn is_added(&self, dep: &Dependency) -> bool {
        self.adds.iter().any(|add| {
            dep.name_in_toml() == add.name.as_str()
                && dep.kind().kind_table() == kind_table(&add.kind)
                && dep.platform().map(|p| p.to_string()).as_deref()
                    == add
                        .target
                        .as_deref()
                        .map(|t| t.parse::<Platform>().map_or_else(|_| t.to_string(), |p| p.to_string()))
                        .as_deref()
        })
    }

    /// 展開した crate `dst` に差分を当てる：ファイルを写し、消すファイルを消す。
    pub fn apply(&self, dst: &Path) -> CargoResult<()> {
        copy_tree(&self.dir, &self.dir, dst)?;
        for name in &self.removed {
            let path = dst.join(name);
            fs::remove_file(&path).with_context(|| {
                format!("the Nocturne port `{}` removes `{}`", self.dir.display(), path.display())
            })?;
        }
        Ok(())
    }
}

/// index の依存の種類の名から、`Dependency::kind_table` の名。
fn kind_table(kind: &str) -> &'static str {
    match kind {
        "build" => "build-dependencies",
        "dev" => "dev-dependencies",
        _ => "dependencies",
    }
}

fn copy_tree(root: &Path, from: &Path, dst: &Path) -> CargoResult<()> {
    for entry in fs::read_dir(from).with_context(|| format!("failed to read `{}`", from.display()))? {
        let entry = entry?;
        let path = entry.path();
        let relative = path.strip_prefix(root).expect("a walked entry is under the root");
        if relative == Path::new(META) {
            continue;
        }
        if entry.file_type()?.is_dir() {
            copy_tree(root, &path, dst)?;
            continue;
        }
        let target = dst.join(relative);
        if let Some(parent) = target.parent() {
            paths::create_dir_all(parent)?;
        }
        fs::copy(&path, &target)
            .with_context(|| format!("failed to copy `{}` to `{}`", path.display(), target.display()))?;
    }
    Ok(())
}
