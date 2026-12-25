//! Tree hashes of package tarballs against what git and Pkg compute: the
//! expected ids were computed by `git add -A && git write-tree` (git
//! 2.43) over the unpacked tarballs, and by Pkg 1.13.5 itself
//! (`Tar.tree_hash` of the tarball, and `GitTools.tree_hash` of the
//! directory `Tar.extract` unpacks it to: the check `Pkg.add` makes) for
//! the ids marked "Pkg" (code review 9.1 F128). julia_clients.rs runs the
//! pinned Julia on these member kinds too.

use registry_eco_julia::fixture::*;
use registry_eco_julia::tree::{ArtifactFiles, Kept, MAX_ARTIFACTS, walk};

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
            mode: 0o644,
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
    // git's and Pkg's (Tar.tree_hash and extract + GitTools.tree_hash).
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
        mode: 0o644,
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

/// A hard link is a copy with its own header's mode (Tar.jl): one whose
/// owner execute bit is its target's hashes as Pkg hashes it; one whose
/// bit differs is refused, since Pkg's id for it (`d5ffcf10…` when the
/// copy gains the bit, `a09f8fac…` when it loses it) is not the one
/// `git write-tree` of a `tar` checkout or `archive.git_tree_hash` gives.
#[test]
fn hard_links_hash_as_pkg_unpacks_them() {
    let run = exec("bin/run.sh", 0o755, "#!/bin/sh\necho hi\n");
    let link = |path: &str, target: &str, mode| Member::HardLink {
        path: path.into(),
        target: target.into(),
        mode,
    };
    // Pkg 1.13.5: Tar.tree_hash = extract + GitTools.tree_hash.
    let same = vec![
        file("Project.toml", "x\n"),
        run.clone(),
        link("bin/again", "bin/run.sh", 0o755),
    ];
    assert_eq!(
        walk(tgz(&same).as_slice()).unwrap().tree_hash,
        "37be527ae64f281f62f060df50d2fa04b8db0734"
    );
    for members in [
        vec![
            file("Project.toml", "x\n"),
            link("copy.toml", "Project.toml", 0o755),
        ],
        vec![
            file("Project.toml", "x\n"),
            run,
            link("bin/again", "bin/run.sh", 0o644),
        ],
    ] {
        let e = walk(tgz(&members).as_slice()).unwrap_err();
        assert!(e.contains("owner execute bit"), "{e}");
    }
}

/// A hard link unpacks to a copy: its bytes count toward the limit (a
/// 1 MiB file and 1024 links to it unpack to more than 1 GiB).
#[test]
fn hard_links_count_toward_the_unpacked_size() {
    use registry_eco_julia::tree::MAX_UNPACKED;
    const MIB: u64 = 1 << 20;
    let mut members = vec![
        file("Project.toml", "x\n"),
        Member::File {
            path: "big".into(),
            mode: 0o644,
            bytes: vec![0; MIB as usize],
        },
    ];
    let links = |n: u64| {
        (0..n).map(|i| Member::HardLink {
            path: format!("copy{i}"),
            target: "big".into(),
            mode: 0o644,
        })
    };
    let under = MAX_UNPACKED / MIB - 1;
    members.extend(links(under - 1));
    let w = walk(tgz(&members).as_slice()).unwrap();
    assert_eq!(w.unpacked, under * MIB + 2);
    members.extend(links(2).map(|m| match m {
        Member::HardLink { path, target, mode } => Member::HardLink {
            path: format!("more-{path}"),
            target,
            mode,
        },
        m => m,
    }));
    let e = walk(tgz(&members).as_slice()).unwrap_err();
    assert!(e.contains("unpacks to more than"), "{e}");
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
                    mode: 0o644,
                },
            ],
            "not a file before it",
        ),
        (vec![Member::Dir { path: "d".into() }], "no file"),
        (
            vec![p(), file("src/A.jl", "1"), file("src/a.jl", "2")],
            "only by case",
        ),
        (
            vec![p(), file("Src/x", "1"), file("src/y", "2")],
            "only by case",
        ),
        (vec![p(), file("project.toml", "")], "only by case"),
        // `é` precomposed (NFC) and decomposed (NFD).
        (
            vec![p(), file("caf\u{e9}.jl", "1"), file("cafe\u{301}.jl", "2")],
            "normalisation",
        ),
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

/// E09 story 4: a walk keeps the root artifact files and finds the
/// selector, however a file system that ignores case could spell them, and
/// never follows a link. The tree's hash is what it was without that.
#[test]
fn the_walk_keeps_the_artifact_files() {
    let kept = |members: &[Member]| walk(tgz(members).as_slice()).unwrap().artifacts;
    let text = |name: &str, t: &str| Some((name.to_owned(), Kept::Text(t.into())));
    let link = |path: &str| Member::Symlink {
        path: path.into(),
        target: "src/x".into(),
    };
    let src = file("src/A.jl", "x\n");

    assert_eq!(
        kept(&[
            src.clone(),
            file("Artifacts.toml", "a"),
            file("JuliaArtifacts.toml", "b"),
            file("src/Artifacts.toml", "c"),
        ]),
        ArtifactFiles {
            julia: text("JuliaArtifacts.toml", "b"),
            plain: text("Artifacts.toml", "a"),
            selector: false,
        }
    );
    assert_eq!(kept(std::slice::from_ref(&src)), ArtifactFiles::default());
    assert_eq!(
        kept(&[file("artifacts.TOML", "a")]).plain,
        text("artifacts.TOML", "a")
    );

    let limit = usize::try_from(MAX_ARTIFACTS).unwrap();
    let whole = "#".repeat(limit);
    assert_eq!(
        kept(&[file("Artifacts.toml", &whole)]).plain,
        text("Artifacts.toml", &whole)
    );
    assert_eq!(
        kept(&[file("Artifacts.toml", &format!("{whole}#"))]).plain,
        Some((
            "Artifacts.toml".to_owned(),
            Kept::TooLarge(MAX_ARTIFACTS + 1)
        ))
    );

    let hard = Member::HardLink {
        path: "Artifacts.toml".into(),
        target: "src/A.jl".into(),
        mode: 0o644,
    };
    for m in [link("Artifacts.toml"), hard] {
        assert_eq!(
            kept(&[src.clone(), m]).plain,
            Some(("Artifacts.toml".to_owned(), Kept::Link))
        );
    }

    for (m, selector) in [
        (file(".pkg/select_artifacts.jl", ""), true),
        (file(".pkg/Select_Artifacts.jl", ""), true),
        (link(".pkg/select_artifacts.jl"), true),
        (link(".pkg"), true),
        (file(".pkg/other.jl", ""), false),
        (file("src/.pkg/select_artifacts.jl", ""), false),
    ] {
        assert_eq!(kept(&[src.clone(), m.clone()]).selector, selector, "{m:?}");
    }

    // Spellings by the thousand: refused as before, and only one was kept.
    assert!(
        walk(tgz(&[file("Artifacts.toml", "a"), file("ARTIFACTS.toml", "b")]).as_slice()).is_err()
    );
}
