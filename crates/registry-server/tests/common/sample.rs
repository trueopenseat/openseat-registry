//! `scripts/coverage-install-sample.sh --sysreqs` in tests (E06 story 6.5):
//! the script asks a real registry; the container engine and what runs in
//! a container are stand-ins.

use super::Reg;
use super::build::TARGET;
use serde_json::json;
use std::path::Path;

/// An executable script, written by a child shell: a descriptor this
/// process had open for writing could be inherited by another test
/// thread's fork, and running the script would fail (ETXTBSY).
pub fn program(path: &Path, body: &str) {
    use std::io::Write as _;
    let mut sh = std::process::Command::new("/bin/sh")
        .args(["-c", "cat >\"$0\" && chmod 755 \"$0\""])
        .arg(path)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let text = format!("#!/usr/bin/env bash\n{body}");
    sh.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
    assert!(sh.wait().unwrap().success());
}

/// Stand-ins, in `dir/bin`, for the engine (which runs the command it is
/// given here) and for what runs in the container; what they are asked goes
/// to `dir/calls`. `dir/image-arch` is the architecture of every image.
pub fn container_stubs(dir: &Path) {
    let (d, bin) = (dir.display(), dir.join("bin"));
    program(
        &bin.join("podman"),
        &format!(
            "case \"$1 $2\" in\n\
             'image inspect') [ \"$3\" != --format ] || cat '{d}/image-arch'; exit 0 ;;\n\
             esac\n\
             echo \"podman $4\" >> '{d}/calls'\n\
             [ \"$1 $2 $3\" = 'run --rm --network=host' ] || exit 125\nshift 4\nexec \"$@\"\n"
        ),
    );
    for pm in ["apt-get", "dnf"] {
        program(
            &bin.join(pm),
            &format!(
                "echo \"{pm} $*\" >> '{d}/calls'\ncase \"$*\" in *nosuch*) exit 100 ;; esac\n"
            ),
        );
    }
    program(&bin.join("rpm"), "exit 1\n");
    program(
        &bin.join("Rscript"),
        &format!("echo \"R $4\" >> '{d}/calls'\nprintf 'ok\\tR 4.5.3\\n'\n"),
    );
}

/// The script run over a sample of version 1.0 of some packages, against a
/// registry.
pub struct Sampler {
    dir: tempfile::TempDir,
    path: String,
}

impl Sampler {
    /// The report alone is made up (a ranking is no matter of these tests):
    /// it names `repository` for each of `packages`. Every other request
    /// goes to the registry.
    pub fn new(reg: &Reg, repository: &str, packages: &[&str]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (d, bin) = (dir.path().display().to_string(), dir.path().join("bin"));
        std::fs::create_dir(&bin).unwrap();
        container_stubs(dir.path());
        std::fs::write(dir.path().join("image-arch"), "amd64").unwrap();
        // The sampled target is x86_64; the engine is a stand-in.
        program(&bin.join("uname"), "echo x86_64\n");
        let sample: Vec<_> = packages
            .iter()
            .map(|p| json!({ "package": p, "version": "1.0", "repository": repository }))
            .collect();
        std::fs::write(
            dir.path().join("coverage"),
            json!({ "ranking": { "date": "2026-12-01", "source": "stub" },
                "targets": [{ "target": TARGET, "r_minors": [{ "r_minor": "4.5",
                    "install_sample": sample }] }] })
            .to_string(),
        )
        .unwrap();
        let path = std::env::var("PATH").unwrap();
        program(
            &bin.join("curl"),
            &format!(
                "case \"$*\" in *{}/api/v1/builds/coverage*)\n\
                 while [ \"$1\" != -o ]; do shift; done; cp '{d}/coverage' \"$2\"; exit ;;\n\
                 esac\nexport PATH='{path}'\nexec curl \"$@\"\n",
                reg.base
            ),
        );
        Self { dir, path }
    }

    /// The exit code, the report with the script's errors, and what the
    /// stand-ins were asked. `repo`: the script's `--repo`.
    pub async fn run(&self, reg: &Reg, repo: Option<&str>) -> (i32, String, String) {
        let dir = self.dir.path();
        let _ = std::fs::remove_file(dir.join("calls"));
        let out = dir.join("sample.tsv");
        let mut c = std::process::Command::new("bash");
        c.arg(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/coverage-install-sample.sh"),
        )
        .args(["--registry", &reg.base, "--target", TARGET])
        .args(["--minor", "4.5", "--sysreqs", "--out"])
        .arg(&out)
        .env("OSR_TOKEN", &reg.token)
        .env(
            "PATH",
            format!("{}:{}", dir.join("bin").display(), self.path),
        );
        if let Some(r) = repo {
            c.args(["--repo", r]);
        }
        let o = tokio::task::spawn_blocking(move || c.output().unwrap())
            .await
            .unwrap();
        let read = |p: &Path| std::fs::read_to_string(p).unwrap_or_default();
        (
            o.status.code().unwrap(),
            format!("{}{}", read(&out), String::from_utf8_lossy(&o.stderr)),
            read(&dir.join("calls")),
        )
    }
}
