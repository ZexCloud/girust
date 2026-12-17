//! Language breakdown of a repository: which languages the code is written in, by size.
//!
//! The method is deliberately simple and explainable: every file in the tree is classified by
//! its file name or extension, vendored / generated / minified files and prose or data formats
//! (Markdown, JSON, YAML, text ...) are ignored, and the rest is summed by blob size. A tree id
//! is content-addressed, so the result for a tree never changes and is cached by it.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use git2::{ObjectType, Oid, Repository, Tree, TreeWalkMode, TreeWalkResult};
use serde::Serialize;

/// Stop walking after this many files; a repository this large is reported from what was seen.
const MAX_FILES: usize = 50_000;
/// A single file larger than this is data or generated, not hand-written code.
const MAX_FILE_BYTES: usize = 1024 * 1024;
const CACHE_ENTRIES: usize = 512;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LanguageShare {
    pub name: &'static str,
    pub color: &'static str,
    pub bytes: u64,
    /// Percent of all counted bytes, one decimal.
    pub percent: f64,
}

/// `(language, colour)` for a path, or None when the file is not counted.
pub fn classify(path: &str) -> Option<(&'static str, &'static str)> {
    let lower = path.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').collect();
    const SKIPPED_DIRS: &[&str] = &[
        "node_modules",
        "vendor",
        "third_party",
        "third-party",
        "target",
        "dist",
        "build",
        "bower_components",
        ".git",
        "__pycache__",
        ".venv",
        "venv",
        "site-packages",
        "pods",
        "deps",
    ];
    if segments[..segments.len() - 1]
        .iter()
        .any(|s| SKIPPED_DIRS.contains(s))
    {
        return None;
    }
    let file = *segments.last()?;
    if file.contains(".min.") || file.ends_with(".lock") || file.ends_with("-lock.json") {
        return None;
    }
    match file {
        "makefile" | "gnumakefile" => return Some(("Makefile", "#427819")),
        "dockerfile" | "containerfile" => return Some(("Dockerfile", "#384d54")),
        "cmakelists.txt" => return Some(("CMake", "#DA3434")),
        "justfile" => return Some(("Just", "#384d54")),
        _ => {}
    }
    let ext = file.rsplit_once('.')?.1;
    Some(match ext {
        "rs" => ("Rust", "#dea584"),
        "py" | "pyw" | "pyi" => ("Python", "#3572A5"),
        "sh" | "bash" | "zsh" | "ksh" => ("Shell", "#89e051"),
        "fish" => ("Fish", "#4aae47"),
        "ps1" | "psm1" => ("PowerShell", "#012456"),
        "bat" | "cmd" => ("Batchfile", "#C1F12E"),
        "js" | "mjs" | "cjs" | "jsx" => ("JavaScript", "#f1e05a"),
        "ts" | "mts" | "cts" | "tsx" => ("TypeScript", "#3178c6"),
        "svelte" => ("Svelte", "#ff3e00"),
        "vue" => ("Vue", "#41b883"),
        "html" | "htm" => ("HTML", "#e34c26"),
        "css" => ("CSS", "#663399"),
        "scss" | "sass" => ("SCSS", "#c6538c"),
        "c" | "h" => ("C", "#555555"),
        "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => ("C++", "#f34b7d"),
        "cs" => ("C#", "#178600"),
        "go" => ("Go", "#00ADD8"),
        "java" => ("Java", "#b07219"),
        "kt" | "kts" => ("Kotlin", "#A97BFF"),
        "swift" => ("Swift", "#F05138"),
        "rb" => ("Ruby", "#701516"),
        "php" => ("PHP", "#4F5D95"),
        "lua" => ("Lua", "#000080"),
        "pl" | "pm" => ("Perl", "#0298c3"),
        "hs" => ("Haskell", "#5e5086"),
        "zig" => ("Zig", "#ec915c"),
        "dart" => ("Dart", "#00B4AB"),
        "ex" | "exs" => ("Elixir", "#6e4a7e"),
        "erl" => ("Erlang", "#B83998"),
        "ml" | "mli" => ("OCaml", "#ef7a08"),
        "scala" => ("Scala", "#c22d40"),
        "clj" | "cljs" => ("Clojure", "#db5855"),
        "r" => ("R", "#198CE7"),
        "jl" => ("Julia", "#a270ba"),
        "sql" => ("SQL", "#e38c00"),
        "nix" => ("Nix", "#7e7eff"),
        "glsl" | "vert" | "frag" | "wgsl" => ("Shader", "#5686a5"),
        "s" | "asm" => ("Assembly", "#6E4C13"),
        "cmake" => ("CMake", "#DA3434"),
        "gd" => ("GDScript", "#355570"),
        "tcl" => ("Tcl", "#e4cc98"),
        _ => return None,
    })
}

fn cache() -> &'static Mutex<HashMap<Oid, Vec<LanguageShare>>> {
    static CACHE: OnceLock<Mutex<HashMap<Oid, Vec<LanguageShare>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The languages of `tree`, largest first. Cached by tree id.
pub fn breakdown(repo: &Repository, tree: &Tree<'_>) -> Vec<LanguageShare> {
    if let Some(hit) = cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&tree.id())
    {
        return hit.clone();
    }
    let result = compute(repo, tree);
    let mut cached = cache().lock().unwrap_or_else(|e| e.into_inner());
    if cached.len() >= CACHE_ENTRIES {
        cached.clear();
    }
    cached.insert(tree.id(), result.clone());
    result
}

fn compute(repo: &Repository, tree: &Tree<'_>) -> Vec<LanguageShare> {
    let mut sums: HashMap<&'static str, (&'static str, u64)> = HashMap::new();
    let odb = repo.odb().ok();
    let mut files = 0usize;
    let _ = tree.walk(TreeWalkMode::PreOrder, |dir, entry| {
        if entry.kind() != Some(ObjectType::Blob) {
            return TreeWalkResult::Ok;
        }
        files += 1;
        if files > MAX_FILES {
            return TreeWalkResult::Abort;
        }
        let Ok(name) = entry.name() else {
            return TreeWalkResult::Ok;
        };
        let path = format!("{dir}{name}");
        if let Some((lang, color)) = classify(&path) {
            // The object header carries the size, so the content is never loaded.
            let size = odb
                .as_ref()
                .and_then(|o| o.read_header(entry.id()).ok())
                .map(|(size, _)| size)
                .unwrap_or(0);
            if size > 0 && size <= MAX_FILE_BYTES {
                sums.entry(lang).or_insert((color, 0)).1 += size as u64;
            }
        }
        TreeWalkResult::Ok
    });
    let total: u64 = sums.values().map(|(_, b)| *b).sum();
    let mut out: Vec<LanguageShare> = sums
        .into_iter()
        .map(|(name, (color, bytes))| LanguageShare {
            name,
            color,
            bytes,
            percent: (bytes as f64 * 1000.0 / total as f64).round() / 10.0,
        })
        .collect();
    out.sort_by(|a, b| b.bytes.cmp(&a.bytes).then(a.name.cmp(b.name)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_by_extension_and_name() {
        assert_eq!(classify("src/main.rs").unwrap().0, "Rust");
        assert_eq!(classify("a/b/Tool.PY").unwrap().0, "Python");
        assert_eq!(classify("install.sh").unwrap().0, "Shell");
        assert_eq!(classify("Makefile").unwrap().0, "Makefile");
        assert_eq!(classify("web/App.svelte").unwrap().0, "Svelte");
        assert_eq!(classify("include/x.h").unwrap().0, "C");
    }

    #[test]
    fn ignores_prose_data_vendored_and_generated_files() {
        for p in [
            "README.md",
            "data.json",
            "config.toml",
            "notes.txt",
            "Cargo.lock",
            "package-lock.json",
            "node_modules/x/index.js",
            "web/dist/app.js",
            "vendor/lib/a.go",
            "static/jquery.min.js",
            "LICENSE",
            "noextension",
        ] {
            assert!(classify(p).is_none(), "{p} should not be counted");
        }
    }

    #[test]
    fn sums_a_real_tree_by_size() {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init(dir.path()).unwrap();
        let mut b = repo.treebuilder(None).unwrap();
        let mut add = |name: &str, content: &str| {
            let id = repo.blob(content.as_bytes()).unwrap();
            b.insert(name, id, 0o100644).unwrap();
        };
        add("a.rs", &"x".repeat(750));
        add("b.py", &"y".repeat(250));
        add("README.md", &"z".repeat(5000));
        let tree = repo.find_tree(b.write().unwrap()).unwrap();
        let got = breakdown(&repo, &tree);
        assert_eq!(got.len(), 2);
        assert_eq!((got[0].name, got[0].percent), ("Rust", 75.0));
        assert_eq!((got[1].name, got[1].percent), ("Python", 25.0));
    }
}
