//! Tree hashes of package tarballs against what git and Pkg compute: the
//! expected ids were computed by `git add -A && git write-tree` (git
//! 2.43) over the unpacked tarballs, and match Pkg 1.13.5's
//! `GitTools.tree_hash` of the directory Pkg unpacks them to (the check
//! `Pkg.add` makes).

use registry_eco_julia::fixture::*;
use registry_eco_julia::tree::walk;

fn exec(path: &str, mode: u32, text: &str) -> Member {
    Member::File {
        path: path.into(),
        mode,
        bytes: text.as_bytes().to_vec(),
    }
}

#[test]
fn hashes_match_git_and_pkg() {
    let plain = vec![
        file("Project.toml", "name = \"A\"\n"),
        file("src/A.jl", "module A end\n"),
    ];
    assert_eq!(
        walk(tgz(&plain).as_slice()).unwrap().tree_hash,
        "484f23dbaf51999a962c44a0f6dd49de4b4b3ec1"
    );
    // An executable, a symbolic link, a hard link, empty directories
    // (left out), names that sort around `a/`, and 0744 (owner exec).
    let mixed = vec![
        file("Project.toml", "x\n"),
        exec("bin/run.sh", 0o755, "#!/bin/sh\necho hi\n"),
        Member::Symlink {
            path: "bin/run".into(),
            target: "run.sh".into(),
        },
        Member::HardLink {
            path: "copy.toml".into(),
            target: "Project.toml".into(),
        },
        Member::Dir {
            path: "empty".into(),
        },
        Member::Dir {
            path: "deep/er".into(),
        },
        file("a.txt", "1\n"),
        file("a/b", "2\n"),
        file("a-c/x", "3\n"),
        exec("ex744", 0o744, "e\n"),
    ];
    let w = walk(tgz(&mixed).as_slice()).unwrap();
    assert_eq!(w.tree_hash, "87cfb0a74c51c08ded2df4c258974928902e66c6");
    assert_eq!(w.project.map(|p| p.1).as_deref(), Some("x\n"));
    // `./` prefixes and member order change nothing.
    let mut dotted: Vec<Member> = mixed
        .iter()
        .rev()
        .filter(|m| !matches!(m, Member::HardLink { .. }))
        .cloned()
        .collect();
    dotted.push(Member::HardLink {
        path: "./copy.toml".into(),
        target: "./Project.toml".into(),
    });
    for m in &mut dotted {
        if let Member::File { path, .. } | Member::Dir { path } | Member::Symlink { path, .. } = m {
            *path = format!("./{path}");
        }
    }
    assert_eq!(
        walk(tgz(&dotted).as_slice()).unwrap().tree_hash,
        "87cfb0a74c51c08ded2df4c258974928902e66c6"
    );
}

#[test]
fn trees_some_reader_would_see_otherwise_are_refused() {
    let p = || file("Project.toml", "x\n");
    for (members, why) in [
        (vec![p(), file("a", "1"), file("a", "2")], "twice"),
        (vec![p(), file("a", "1"), file("a/b", "2")], "under a file"),
        (vec![p(), file(".git/config", "")], ".git"),
        (vec![p(), file("src/.git", "")], ".git"),
        (
            vec![
                p(),
                Member::Raw {
                    path: "../x".into(),
                    bytes: Vec::new(),
                },
            ],
            "climbs",
        ),
        (
            vec![
                p(),
                Member::Raw {
                    path: "/etc/x".into(),
                    bytes: Vec::new(),
                },
            ],
            "absolute",
        ),
        (vec![p(), exec("g", 0o654, "")], "group or others"),
        (
            vec![
                p(),
                Member::HardLink {
                    path: "h".into(),
                    target: "nope".into(),
                },
            ],
            "not a file before it",
        ),
        (vec![Member::Dir { path: "d".into() }], "no file"),
    ] {
        let e = walk(tgz(&members).as_slice()).unwrap_err();
        assert!(e.contains(why), "{why}: {e}");
    }
    assert!(walk(&b"not a tarball"[..]).is_err());
}

#[test]
fn julia_project_wins_over_project() {
    let w = walk(
        tgz(&[
            file("Project.toml", "p\n"),
            file("JuliaProject.toml", "j\n"),
        ])
        .as_slice(),
    )
    .unwrap();
    assert_eq!(w.project.unwrap().0, "JuliaProject.toml");
    let w = walk(tgz(&[file("sub/Project.toml", "p\n")]).as_slice()).unwrap();
    assert!(w.project.is_none(), "only the root's counts");
}
