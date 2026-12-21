//! Runs the tests of `build/stamp.rs`, the std-only source every `build.rs` that stamps a
//! binary (`fl-cli`, `fl-store`, `fl-hub`, `fl-host`) includes by path. `fl-core` itself stays free of
//! IO: the stamping code is not part of its library.

#[path = "../build/stamp.rs"]
mod stamp;

/// The build script as cargo runs it: compile `stamp::emit` into a program and read the
/// `cargo:` lines it prints.
mod as_a_build_script {
    use std::path::{Path, PathBuf};
    use std::process::Command;

    fn compile(dir: &Path) -> PathBuf {
        let stamp = Path::new(env!("CARGO_MANIFEST_DIR")).join("build/stamp.rs");
        let main = dir.join("main.rs");
        std::fs::write(
            &main,
            format!(
                "#[path = {:?}]\nmod stamp;\nfn main() {{ stamp::emit(&[\".\"]); }}\n",
                stamp.display().to_string()
            ),
        )
        .unwrap();
        compile_file(&main, dir)
    }

    pub(super) fn compile_file(source: &Path, dir: &Path) -> PathBuf {
        let exe = dir.join(format!("stamper{}", std::env::consts::EXE_SUFFIX));
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let out = Command::new(rustc)
            .args(["--edition", "2024", "-o"])
            .arg(&exe)
            .arg(source)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        exe
    }

    pub(super) fn run(
        exe: &Path,
        manifest_dir: &Path,
        ceiling: &Path,
        env: &[(&str, &str)],
    ) -> Vec<String> {
        let mut cmd = Command::new(exe);
        cmd.env_remove("SOURCE_DATE_EPOCH")
            .env_remove("FL_RELEASE_ID")
            .env("CARGO_MANIFEST_DIR", manifest_dir)
            .env("GIT_CEILING_DIRECTORIES", ceiling);
        for (k, v) in env {
            cmd.env(k, v);
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(String::from)
            .collect()
    }

    fn value<'a>(lines: &'a [String], key: &str) -> Option<&'a str> {
        let prefix = format!("cargo:rustc-env={key}=");
        lines.iter().find_map(|l| l.strip_prefix(&prefix))
    }

    #[test]
    fn a_tree_that_is_no_checkout_builds_with_unknown_stamps() {
        let tmp = tempfile::tempdir().unwrap();
        let exe = compile(tmp.path());
        let pkg = tmp.path().join("tarball/crates/x");
        std::fs::create_dir_all(&pkg).unwrap();

        let lines = run(
            &exe,
            &pkg,
            tmp.path(),
            &[
                ("SOURCE_DATE_EPOCH", "1700000000"),
                (
                    "FL_BUILD_FERROHOST_COMMIT",
                    "0123456789abcdef0123456789abcdef01234567",
                ),
            ],
        );
        assert_eq!(value(&lines, "FL_BUILD_COMMIT"), Some("unknown"));
        assert_eq!(value(&lines, "FL_BUILD_FERROHOST_COMMIT"), Some("unknown"));
        assert_eq!(value(&lines, "FL_BUILD_DIRTY"), Some("unknown"));
        // SOURCE_DATE_EPOCH, not the clock.
        assert_eq!(value(&lines, "FL_BUILD_TIME"), Some("1700000000"));
        assert_eq!(value(&lines, "FL_RELEASE_ID"), None);
        assert!(lines.contains(&"cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH".to_string()));

        // Without it (or with a malformed one) the build time is the clock.
        for env in [&[][..], &[("SOURCE_DATE_EPOCH", "not-a-number")][..]] {
            let lines = run(&exe, &pkg, tmp.path(), env);
            let t: u64 = value(&lines, "FL_BUILD_TIME").unwrap().parse().unwrap();
            assert!(t > 1_700_000_000, "{t}");
        }

        // Never a release id: without a checkout the tree is not known to be clean.
        let lines = run(&exe, &pkg, tmp.path(), &[("FL_RELEASE_ID", "2026.11.0")]);
        assert_eq!(value(&lines, "FL_RELEASE_ID"), None);
    }

    fn git(dir: &Path, args: &[&str]) -> bool {
        let mut cmd = Command::new("git");
        cmd.arg("-C")
            .arg(dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args);
        super::stamp::scrub_git_env(&mut cmd)
            .output()
            .is_ok_and(|o| o.status.success())
    }

    fn read_git(dir: &Path, args: &[&str]) -> String {
        let mut cmd = Command::new("git");
        cmd.arg("-C").arg(dir).args(args);
        let out = super::stamp::scrub_git_env(&mut cmd).output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    fn run_cargo(pkg: &Path, target: &Path) -> String {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let out = Command::new(cargo)
            .current_dir(pkg)
            .args(["run", "--offline", "--quiet"])
            .env("CARGO_TARGET_DIR", target)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    /// A committed checkout shaped like this workspace (the marker file is what makes it
    /// one) with one crate, `crates/x`, whose directory is the returned manifest directory.
    /// `None`, with a SKIP line, when git is not usable here.
    fn checkout(tmp: &Path, test: &str) -> Option<(PathBuf, PathBuf)> {
        let repo = tmp.join("repo");
        let krate = repo.join("crates/x");
        std::fs::create_dir_all(krate.join("src")).unwrap();
        std::fs::create_dir_all(repo.join("crates/core/build")).unwrap();
        if !git(&repo, &["init", "-q"]) {
            eprintln!("SKIP {test}: `git init` failed (no usable git)");
            return None;
        }
        std::fs::write(repo.join("crates/core/build/stamp.rs"), "").unwrap();
        std::fs::write(krate.join("src/a.rs"), "").unwrap();
        std::fs::write(krate.join("Cargo.toml"), "").unwrap();
        std::fs::write(repo.join("Cargo.lock"), "").unwrap();
        std::fs::write(repo.join("Cargo.toml"), "").unwrap();
        assert!(git(&repo, &["add", "."]));
        assert!(git(&repo, &["commit", "-q", "-m", "one"]));
        Some((repo, krate))
    }

    #[test]
    fn a_git_checkout_is_stamped_with_its_commit_and_watched() {
        let tmp = tempfile::tempdir().unwrap();
        let Some((repo, krate)) = checkout(tmp.path(), "a_git_checkout_is_stamped") else {
            return;
        };
        let exe = compile(tmp.path());
        let lines = run(&exe, &krate, tmp.path(), &[("SOURCE_DATE_EPOCH", "5")]);
        let commit = value(&lines, "FL_BUILD_COMMIT").unwrap();
        assert_eq!(commit.len(), 40, "{lines:?}");
        assert_eq!(value(&lines, "FL_BUILD_DIRTY"), Some("false"));
        assert_eq!(value(&lines, "FL_BUILD_TIME"), Some("5"));
        let watched = |suffix: &str| {
            lines
                .iter()
                .any(|l| l.starts_with("cargo:rerun-if-changed=") && l.ends_with(suffix))
        };
        assert!(watched(".git/HEAD"), "{lines:?}");
        assert!(watched("crates/x/src"));
        assert!(watched("Cargo.lock"));
        // Never the index and never the whole crates directory: either one reruns the script
        // on edits and `git add`s that cannot change what it prints, and a rerun rebuilds.
        assert!(!watched(".git/index"));
        assert!(!watched("crates"));
        std::fs::write(krate.join("src/a.rs"), "// edit").unwrap();
        let lines = run(&exe, &krate, tmp.path(), &[]);
        assert_eq!(value(&lines, "FL_BUILD_DIRTY"), Some("true"));
        assert_eq!(value(&lines, "FL_BUILD_COMMIT"), Some(commit));
        let _ = repo;
    }

    #[test]
    fn shared_stamp_changes_mark_a_binary_without_core_dirty() {
        let tmp = tempfile::tempdir().unwrap();
        let Some((repo, krate)) = checkout(tmp.path(), "shared_stamp_changes") else {
            return;
        };
        let core_source = repo.join("crates/core/src/lib.rs");
        std::fs::create_dir_all(core_source.parent().unwrap()).unwrap();
        std::fs::write(&core_source, "").unwrap();
        assert!(git(&repo, &["add", "."]));
        assert!(git(&repo, &["commit", "-q", "-m", "core runtime"]));
        let exe = compile(tmp.path());
        let dirty =
            || value(&run(&exe, &krate, tmp.path(), &[]), "FL_BUILD_DIRTY").map(String::from);
        assert_eq!(dirty().as_deref(), Some("false"));
        // This binary shares the build helper but does not depend on core's runtime.
        std::fs::write(core_source, "// unrelated runtime edit").unwrap();
        assert_eq!(dirty().as_deref(), Some("false"));
        std::fs::write(repo.join("crates/core/build/stamp.rs"), "// helper edit").unwrap();
        assert_eq!(dirty().as_deref(), Some("true"));
    }

    #[test]
    fn shared_stamp_is_watched_without_core_runtime_sources() {
        let tmp = tempfile::tempdir().unwrap();
        let Some((repo, krate)) = checkout(tmp.path(), "shared_stamp_is_watched") else {
            return;
        };
        std::fs::create_dir_all(repo.join("crates/core/src")).unwrap();
        let exe = compile(tmp.path());
        let lines = run(&exe, &krate, tmp.path(), &[]);
        let watched = |relative: &str| {
            lines.contains(&format!(
                "cargo:rerun-if-changed={}",
                repo.join(relative).canonicalize().unwrap().display()
            ))
        };
        assert!(watched("crates/core/build/stamp.rs"), "{lines:?}");
        assert!(!watched("crates/core/src"));
    }

    /// The same sources always stamp the same bytes, whatever the clock, and the status read
    /// does not write the index (which would make the script rerun for its own write).
    #[test]
    fn a_rerun_on_the_same_head_prints_the_same_bytes_whatever_the_clock_or_the_index() {
        let tmp = tempfile::tempdir().unwrap();
        let Some((repo, krate)) = checkout(tmp.path(), "a_rerun_on_the_same_head") else {
            return;
        };
        let exe = compile(tmp.path());
        let first = run(&exe, &krate, tmp.path(), &[]);
        let t: u64 = value(&first, "FL_BUILD_TIME").unwrap().parse().unwrap();
        // The commit's own time, not the clock: it is in the past, and it stays put.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(t > 1_600_000_000 && t <= now, "{t} vs {now}");
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert_eq!(first, run(&exe, &krate, tmp.path(), &[]));

        // A change of the index only (stage an edit): identical output.
        std::fs::write(krate.join("src/a.rs"), "// edit").unwrap();
        let dirty = run(&exe, &krate, tmp.path(), &[]);
        assert_eq!(value(&dirty, "FL_BUILD_DIRTY"), Some("true"));
        assert!(git(&repo, &["add", "crates/x/src/a.rs"]));
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert_eq!(dirty, run(&exe, &krate, tmp.path(), &[]));

        // The status read leaves the index file alone.
        let index = repo.join(".git/index");
        let before = std::fs::metadata(&index).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        run(&exe, &krate, tmp.path(), &[]);
        assert_eq!(
            std::fs::metadata(&index).unwrap().modified().unwrap(),
            before
        );

        // Committing moves HEAD: the commit changes, as it must, and the tree is clean.
        assert!(git(&repo, &["commit", "-q", "-m", "two"]));
        let after = run(&exe, &krate, tmp.path(), &[]);
        assert_ne!(
            value(&after, "FL_BUILD_COMMIT"),
            value(&first, "FL_BUILD_COMMIT")
        );
        assert_eq!(value(&after, "FL_BUILD_DIRTY"), Some("false"));
    }

    #[test]
    fn a_release_id_is_forwarded_for_a_clean_tree_only() {
        let tmp = tempfile::tempdir().unwrap();
        let Some((_, krate)) = checkout(tmp.path(), "a_release_id_is_forwarded") else {
            return;
        };
        let exe = compile(tmp.path());
        let env = [("FL_RELEASE_ID", "2026.11.0")];
        let release = |dir: &Path| {
            value(&run(&exe, dir, tmp.path(), &env), "FL_RELEASE_ID").map(String::from)
        };
        assert_eq!(release(&krate).as_deref(), Some("2026.11.0"));
        std::fs::write(krate.join("src/a.rs"), "// edit").unwrap();
        assert_eq!(release(&krate), None);
        // No checkout at all: the dirty flag is unknown, so no release id either.
        let pkg = tmp.path().join("tarball");
        std::fs::create_dir_all(&pkg).unwrap();
        assert_eq!(release(&pkg), None);
    }

    #[test]
    fn cargo_refreshes_parent_and_tracked_ferrohost_stamps_when_a_loose_ref_appears() {
        let tmp = tempfile::tempdir().unwrap();
        let Some((repo, krate)) = checkout(tmp.path(), "cargo_refreshes_parent_stamps") else {
            return;
        };
        let host = repo.join("components/FerroHost");
        std::fs::create_dir_all(host.join("src")).unwrap();
        std::fs::write(
            repo.join("Cargo.toml"),
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/x\", \"components/FerroHost\"]\n",
        )
        .unwrap();
        std::fs::write(
            krate.join("Cargo.toml"),
            "[package]\nname = \"probe\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
             [dependencies]\nfixture-host = { path = \"../../components/FerroHost\" }\n",
        )
        .unwrap();
        std::fs::write(
            host.join("Cargo.toml"),
            "[package]\nname = \"fixture-host\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        std::fs::write(host.join("src/lib.rs"), "pub fn linked() {}").unwrap();
        std::fs::write(
            krate.join("src/main.rs"),
            r#"fn main() {
                fixture_host::linked();
                println!("{}", env!("FL_BUILD_COMMIT"));
                println!("{}", env!("FL_BUILD_FERROHOST_COMMIT"));
            }"#,
        )
        .unwrap();
        let stamp = Path::new(env!("CARGO_MANIFEST_DIR")).join("build/stamp.rs");
        std::fs::write(
            krate.join("build.rs"),
            format!(
                "#[path = {:?}]\nmod stamp;\n\
                 fn main() {{ stamp::emit(&[\".\", \"../../components/FerroHost\"]); }}\n",
                stamp.display().to_string()
            ),
        )
        .unwrap();
        let target = tmp.path().join("target");
        run_cargo(&krate, &target); // Generate Cargo.lock before committing the fixture.
        assert!(git(&repo, &["add", "."]));
        assert!(git(
            &repo,
            &["commit", "-q", "-m", "track probe and FerroHost"]
        ));
        assert!(git(&repo, &["pack-refs", "--all"]));
        let git_dir = repo.join(".git");
        let loose_ref = git_dir.join(read_git(&repo, &["symbolic-ref", "HEAD"]));
        assert!(!loose_ref.exists());
        let first = read_git(&repo, &["rev-parse", "HEAD"]);
        assert_eq!(run_cargo(&krate, &target), format!("{first}\n{first}"));

        let packed_refs = std::fs::read(git_dir.join("packed-refs")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        std::fs::write(repo.join("README.md"), "docs only\n").unwrap();
        assert!(git(&repo, &["add", "README.md"]));
        assert!(git(&repo, &["commit", "-q", "-m", "docs only"]));
        assert!(loose_ref.is_file());
        assert_eq!(
            std::fs::read(git_dir.join("packed-refs")).unwrap(),
            packed_refs
        );
        let second = read_git(&repo, &["rev-parse", "HEAD"]);
        assert_ne!(first, second);
        assert_eq!(run_cargo(&krate, &target), format!("{second}\n{second}"));
    }

    #[test]
    fn cargo_refreshes_the_ferrohost_stamp_when_only_git_metadata_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg = tmp.path().join("crates/probe");
        let host = tmp.path().join("submodules/FerroHost");
        let host_crate = host.join("host");
        std::fs::create_dir_all(pkg.join("src")).unwrap();
        std::fs::create_dir_all(host_crate.join("src")).unwrap();
        if !git(&host, &["--version"]) {
            eprintln!("SKIP cargo_refreshes_the_ferrohost_stamp: no usable git");
            return;
        }
        std::fs::write(
            pkg.join("Cargo.toml"),
            "[package]\nname = \"probe\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
             [dependencies]\nfixture-host = { path = \"../../submodules/FerroHost/host\" }\n",
        )
        .unwrap();
        std::fs::write(
            host_crate.join("Cargo.toml"),
            "[package]\nname = \"fixture-host\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        std::fs::write(host_crate.join("src/lib.rs"), "pub fn linked() {}").unwrap();
        std::fs::write(
            pkg.join("src/main.rs"),
            "fn main() { fixture_host::linked(); println!(\"{}\", env!(\"FL_BUILD_FERROHOST_COMMIT\")); }",
        )
        .unwrap();
        let stamp = Path::new(env!("CARGO_MANIFEST_DIR")).join("build/stamp.rs");
        std::fs::write(
            pkg.join("build.rs"),
            format!(
                "#[path = {:?}]\nmod stamp;\n\
                 fn main() {{ stamp::emit(&[\".\", \"../../submodules/FerroHost/host\"]); }}\n",
                stamp.display().to_string()
            ),
        )
        .unwrap();

        let cargo_run = || run_cargo(&pkg, &tmp.path().join("target"));
        assert_eq!(cargo_run(), "unknown");
        let git_dir = tmp.path().join("host.git");
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert!(git(
            &host,
            &[
                "init",
                "-q",
                "--separate-git-dir",
                git_dir.to_str().unwrap()
            ]
        ));
        assert_eq!(cargo_run(), "unknown");
        // Only the already-linked Git directory changes when its first ref is written.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert!(git(&host, &["add", "."]));
        assert!(git(&host, &["commit", "-q", "-m", "first child commit"]));
        let first = read_git(&host, &["rev-parse", "HEAD"]);
        assert_eq!(cargo_run(), first);

        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert!(git(&host, &["pack-refs", "--all"]));
        let loose_ref = git_dir.join(read_git(&host, &["symbolic-ref", "HEAD"]));
        assert!(!loose_ref.exists());
        assert_eq!(cargo_run(), first);
        let packed_refs = std::fs::read(git_dir.join("packed-refs")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert!(git(
            &host,
            &["commit", "-q", "--allow-empty", "-m", "new loose ref"]
        ));
        assert!(loose_ref.is_file());
        assert_eq!(
            std::fs::read(git_dir.join("packed-refs")).unwrap(),
            packed_refs
        );
        let second = read_git(&host, &["rev-parse", "HEAD"]);
        assert_ne!(first, second);
        assert_eq!(cargo_run(), second);

        let foreign = tmp.path().join("foreign");
        std::fs::create_dir(&foreign).unwrap();
        let unchanged_paths = [
            host_crate.join("src/lib.rs"),
            host.join(".git"),
            git_dir.join("HEAD"),
            loose_ref,
        ];
        let unchanged_bytes = unchanged_paths
            .clone()
            .map(|path| std::fs::read(path).unwrap());
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert!(git(
            &host,
            &["config", "core.worktree", foreign.to_str().unwrap()]
        ));
        assert_eq!(read_git(&host, &["rev-parse", "HEAD"]), second);
        assert_eq!(cargo_run(), "unknown");
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert!(git(&host, &["config", "--unset", "core.worktree"]));
        assert_eq!(cargo_run(), second);
        assert_eq!(
            unchanged_paths.map(|path| std::fs::read(path).unwrap()),
            unchanged_bytes
        );
    }

    #[test]
    fn editing_an_adapter_refreshes_only_the_joint_store_stamp() {
        // Exercise Cargo's metadata and fingerprinting with the real build scripts and a
        // small, dependency-free version of the installer's package graph.
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let write = |relative: &str, content: &str| {
            let path = repo.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        };
        write(
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/*\"]\n",
        );
        let adapter = "components/FerroHost/adapters/grok/mcp-target";
        let core_manifest: toml::Table = toml::from_str(
            &std::fs::read_to_string(source.join("crates/core/Cargo.toml")).unwrap(),
        )
        .unwrap();
        let links = core_manifest["package"]["links"].as_str().unwrap();
        for (dir, name, manifest) in [
            (
                "crates/core",
                "fl-core",
                format!(
                    "links = {links:?}\n[features]\ndefault = [\"host-integrations\"]\n\
                     host-integrations = [\"dep:adapter\"]\n[dependencies]\n\
                     adapter = {{ path = \"../../{adapter}\", optional = true }}\n"
                ),
            ),
            (
                "crates/cli",
                "fl-cli",
                "[[bin]]\nname = \"fl\"\npath = \"src/main.rs\"\n\
                 [dependencies]\nfl-core = { path = \"../core\" }\n"
                    .into(),
            ),
            (
                "crates/store",
                "fl-store",
                "[[bin]]\nname = \"ferrostore\"\npath = \"src/main.rs\"\n\
                 [dependencies]\nfl-core = { path = \"../core\", default-features = false }\n"
                    .into(),
            ),
            (adapter, "adapter", String::new()),
        ] {
            write(
                &format!("{dir}/Cargo.toml"),
                &format!(
                    "[package]\nname = {name:?}\nversion = \"0.0.0\"\nedition = \"2024\"\n{manifest}"
                ),
            );
        }
        let adapter_source = format!("{adapter}/src/lib.rs");
        write(&adapter_source, "");
        write("crates/core/src/lib.rs", "");
        write("crates/cli/src/main.rs", "fn main() {}");
        write(
            "crates/store/src/main.rs",
            r#"fn main() { println!("{}", env!("FL_BUILD_DIRTY")); }"#,
        );
        for path in [
            "crates/core/build.rs",
            "crates/core/build/stamp.rs",
            "crates/store/build.rs",
        ] {
            write(path, &std::fs::read_to_string(source.join(path)).unwrap());
        }

        let target = tmp.path().join("target");
        let cargo = |args: &[&str]| {
            let out = Command::new(env!("CARGO"))
                .current_dir(&repo)
                .env("CARGO_TARGET_DIR", &target)
                .args(args)
                .arg("--offline")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&out.stderr),
                String::from_utf8_lossy(&out.stdout)
            );
            out.stdout
        };
        cargo(&["generate-lockfile"]);
        assert!(git(&repo, &["init", "-q"]));
        assert!(git(&repo, &["add", "."]));
        assert!(git(&repo, &["commit", "-qm", "clean installer sources"]));

        let dirty = |extra: &[&str]| {
            let mut args = vec![
                "build",
                "--locked",
                "--message-format=json",
                "-p",
                "fl-store",
                "--bin",
                "ferrostore",
            ];
            args.extend_from_slice(extra);
            let stdout = String::from_utf8(cargo(&args)).unwrap();
            let executable = stdout
                .lines()
                .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                .filter(|message| {
                    message["reason"] == "compiler-artifact"
                        && message["target"]["name"] == "ferrostore"
                })
                .find_map(|message| message["executable"].as_str().map(PathBuf::from))
                .expect("Cargo did not report the ferrostore executable");
            let out = Command::new(executable).output().unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        };
        let joint = ["-p", "fl-cli", "--bin", "fl"];
        assert_eq!(dirty(&[]), "false");
        assert_eq!(dirty(&joint), "false");
        std::thread::sleep(std::time::Duration::from_millis(1100));
        write(&adapter_source, "// modified adapter");
        assert_eq!(dirty(&joint), "true");
        assert_eq!(dirty(&[]), "false");
    }
}

/// Every `build.rs` names the crates its package builds from. A crate added to the package's
/// path dependencies and not to the list would leave the dirty flag stale for edits in it.
mod closure {
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    fn crates_dir() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
    }

    fn dependency_tree(krate: &Path, edges: &str, selection: &[&str]) -> String {
        let mut cargo = Command::new(env!("CARGO"));
        cargo.current_dir(krate).args([
            "tree",
            "--offline",
            "--locked",
            "--edges",
            edges,
            "--format",
            "{p}",
            "--color",
            "never",
        ]);
        // The verification workflow's all-target registry check fetches foreign dependencies
        // before running these tests. A native Cargo cache is sufficient for local runs.
        if std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true") {
            cargo.args(["--target", "all"]);
        }
        let output = cargo.args(selection).output().unwrap();
        assert!(
            output.status.success(),
            "{}: {}",
            krate.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn assert_store_boundary<'a>(packages: impl Iterator<Item = &'a str>) {
        let implementations: BTreeSet<_> = packages
            .filter(|&name| {
                name == "fl-host"
                    || (name.starts_with("ferrohost-") && name != "ferrohost-contracts")
            })
            .collect();
        assert!(implementations.is_empty(), "{implementations:?}");
    }

    #[test]
    fn store_builds_and_tests_use_only_neutral_ferrohost_contracts() {
        let tree = dependency_tree(
            &crates_dir().join("store"),
            "normal,build,dev",
            &["--prefix", "none"],
        );
        assert_store_boundary(
            tree.lines()
                .filter_map(|line| line.split_whitespace().next()),
        );
    }

    #[test]
    fn standalone_store_disables_core_defaults_and_locks_only_neutral_ferrohost_contracts() {
        // The standalone lock can resolve versions outside the platform's offline cache.
        let store = crates_dir().join("../components/FerroStore");
        let manifest: toml::Table =
            toml::from_str(&std::fs::read_to_string(store.join("Cargo.toml")).unwrap()).unwrap();
        for section in ["dependencies", "dev-dependencies"] {
            assert_eq!(
                manifest[section]["fl-core"]["default-features"].as_bool(),
                Some(false),
                "{section}.fl-core"
            );
        }
        let lock: toml::Table =
            toml::from_str(&std::fs::read_to_string(store.join("Cargo.lock")).unwrap()).unwrap();
        let packages = lock["package"].as_array().unwrap();
        assert_store_boundary(
            packages
                .iter()
                .map(|package| package["name"].as_str().unwrap()),
        );
    }

    /// Local packages in this binary's default build.
    fn closure(krate: &Path) -> BTreeSet<PathBuf> {
        let tree = dependency_tree(krate, "normal,build", &["--prefix", "none"]);
        path_packages(tree.lines())
    }

    fn path_packages<'a>(lines: impl Iterator<Item = &'a str>) -> BTreeSet<PathBuf> {
        lines
            .map(|line| line.strip_suffix(" (*)").unwrap_or(line))
            .filter_map(|line| line.split_once(" (")?.1.strip_suffix(')'))
            .map(Path::new)
            .filter(|path| path.is_absolute())
            .map(|path| path.canonicalize().unwrap())
            .collect()
    }

    /// The crates a `build.rs` hands to `stamp::emit(&[...])`: `"."` is the package itself.
    fn listed(krate: &Path) -> BTreeSet<PathBuf> {
        let text = std::fs::read_to_string(krate.join("build.rs")).unwrap();
        let call = text.split("stamp::emit(&[").nth(1).expect("an emit call");
        call.split("])")
            .next()
            .unwrap()
            .split(',')
            .map(|e| e.trim().trim_matches('"'))
            .filter(|e| !e.is_empty())
            .map(|path| krate.join(path).canonicalize().unwrap())
            .collect()
    }

    #[test]
    fn each_build_script_names_its_whole_path_dependency_closure() {
        let crates = crates_dir();
        let host = crates.join("../components/FerroHost/host");
        for krate in [crates.join("cli"), crates.join("hub"), host] {
            let want = closure(&krate);
            assert!(want.len() > 1, "{}: {want:?}", krate.display());
            assert_eq!(listed(&krate), want, "{}/build.rs", krate.display());
        }
    }

    #[test]
    fn store_watches_exact_path_dependencies_in_direct_and_joint_builds() {
        use super::as_a_build_script::{compile_file, run};

        let store = crates_dir().join("store").canonicalize().unwrap();
        let root = store.parent().unwrap().parent().unwrap();
        let joint = dependency_tree(
            &store,
            "normal,build",
            &[
                "-p",
                "fl-cli",
                "-p",
                "fl-store",
                "--prefix",
                "depth",
                "--no-dedupe",
            ],
        );
        let mut lines = joint.lines();
        let store_root = lines.find(|line| line.starts_with("0fl-store ")).unwrap();
        let store_tree =
            std::iter::once(store_root).chain(lines.take_while(|l| !l.starts_with('0')));
        let joint_paths = path_packages(store_tree);
        let direct_paths = closure(&store);
        assert!(joint_paths.is_superset(&direct_paths));
        assert!(joint_paths.len() > direct_paths.len());

        let tmp = tempfile::tempdir().unwrap();
        let exe = compile_file(&store.join("build.rs"), tmp.path());
        for (host_integrations, expected) in [("0", direct_paths), ("1", joint_paths)] {
            let lines = run(
                &exe,
                &store,
                tmp.path(),
                &[("DEP_FL_CORE_BUILD_HOST_INTEGRATIONS", host_integrations)],
            );
            let watched: BTreeSet<_> = lines
                .iter()
                .filter_map(|line| line.strip_prefix("cargo:rerun-if-changed="))
                .map(Path::new)
                .filter(|path| path.ends_with("Cargo.toml"))
                .filter_map(Path::parent)
                .filter(|&path| path != root && path != root.join("components/FerroHost"))
                .map(Path::to_path_buf)
                .collect();
            assert_eq!(watched, expected, "host-integrations={host_integrations}");
        }
    }

    #[test]
    fn the_closure_reader_sees_the_real_dependencies() {
        let crates = crates_dir().canonicalize().unwrap();
        let ferrohost = crates.parent().unwrap().join("components/FerroHost");
        assert_eq!(
            closure(&crates.join("store")),
            BTreeSet::from([
                crates.join("store"),
                crates.join("core"),
                ferrohost.join("contracts"),
            ])
        );
        assert_eq!(
            closure(&ferrohost.join("host")),
            BTreeSet::from([ferrohost.join("host"), ferrohost.join("proto")])
        );
        let cli = closure(&crates.join("cli"));
        let hub = closure(&crates.join("hub"));
        let grok_model_evidence = ferrohost.join("adapters/grok/model-evidence");
        assert!(cli.contains(&crates.join("hub")));
        assert!(cli.contains(&grok_model_evidence));
        assert!(hub.contains(&crates.join("store")));
        assert!(hub.contains(&grok_model_evidence));
        for vendor in ["claude", "grok"] {
            let quota_evidence = ferrohost
                .join("adapters")
                .join(vendor)
                .join("quota-evidence");
            assert!(cli.contains(&quota_evidence));
            assert!(hub.contains(&quota_evidence));
        }
    }
}
