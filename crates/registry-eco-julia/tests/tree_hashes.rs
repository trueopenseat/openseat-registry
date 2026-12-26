//! Tree hashes of package tarballs against what git and Pkg compute: the
//! expected ids were computed by `git add -A && git write-tree` (git
//! 2.43) over the unpacked tarballs, and by Pkg 1.13.5 itself
//! (`Tar.tree_hash` of the tarball, and `GitTools.tree_hash` of the
//! directory `Tar.extract` unpacks it to: the check `Pkg.add` makes) for
//! the ids marked "Pkg" (code review 9.1 F128). julia_clients.rs runs the
//! pinned Julia on these member kinds too.

use registry_eco_julia::fixture::*;
use registry_eco_julia::tree::{ArtifactFile, Kept, MAX_ARTIFACT_FILES, MAX_ARTIFACTS, walk};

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

/// E09 story 4: a walk keeps the artifact files, wherever they are and
/// however a file system that ignores case could spell them, within one
/// bound for all; it finds the selector and never follows a link. The
/// tree's hash is what it was without that.
#[test]
fn the_walk_keeps_the_artifact_files() {
    let kept = |members: &[Member]| walk(tgz(members).as_slice()).unwrap().artifacts;
    let of = |path: &str, kept: Kept| ArtifactFile {
        path: path.to_owned(),
        julia: path.contains("Julia"),
        kept,
    };
    let text = |path: &str, t: &str| of(path, Kept::Text(t.into()));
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
            file("src/MyArtifacts.toml", "d"),
        ])
        .files,
        [
            text("Artifacts.toml", "a"),
            text("JuliaArtifacts.toml", "b"),
            text("src/Artifacts.toml", "c"),
        ]
    );
    let none = kept(std::slice::from_ref(&src));
    assert!(none.files.is_empty() && !none.more && !none.selector);
    // As macOS (case folding; HFS+ ignores U+200C) and Windows find them.
    for name in [
        "artifacts.TOML",
        "Artifact\u{17f}.toml",
        "Arti\u{200c}facts.toml",
    ] {
        assert_eq!(kept(&[file(name, "a")]).files, [text(name, "a")]);
    }

    let limit = usize::try_from(MAX_ARTIFACTS).unwrap();
    let half = "#".repeat(limit / 2);
    assert_eq!(
        kept(&[
            file("Artifacts.toml", &half),
            file("a/Artifacts.toml", &half),
            file("b/Artifacts.toml", "#"),
        ])
        .files,
        [
            text("Artifacts.toml", &half),
            text("a/Artifacts.toml", &half),
            of("b/Artifacts.toml", Kept::TooLarge(1)),
        ],
        "one bound for all"
    );
    let many: Vec<Member> = (0..=MAX_ARTIFACT_FILES)
        .map(|i| file(&format!("d{i}/Artifacts.toml"), ""))
        .collect();
    let all = kept(&many);
    assert_eq!((all.files.len(), all.more), (MAX_ARTIFACT_FILES, true));
    let deep = kept(&[file(&format!("{}Artifacts.toml", "dd/".repeat(100)), "")]);
    assert!(deep.files.is_empty() && deep.more);

    let hard = Member::HardLink {
        path: "Artifacts.toml".into(),
        target: "src/A.jl".into(),
        mode: 0o644,
    };
    for m in [link("Artifacts.toml"), hard] {
        assert_eq!(
            kept(&[src.clone(), m]).files,
            [of("Artifacts.toml", Kept::Link)]
        );
    }

    for (m, selector) in [
        (file(".pkg/select_artifacts.jl", ""), true),
        (file(".pkg/Select_Artifact\u{17f}.jl", ""), true),
        (link(".pkg/select_artifacts.jl"), true),
        (link(".pkg"), true),
        (file(".pkg/other.jl", ""), false),
        (file("src/.pkg/select_artifacts.jl", ""), false),
    ] {
        assert_eq!(kept(&[src.clone(), m.clone()]).selector, selector, "{m:?}");
    }

    // Two spellings: refused as before.
    let twins = [file("Artifacts.toml", "a"), file("ARTIFACTS.toml", "b")];
    assert!(walk(tgz(&twins).as_slice()).is_err());
}

/// A spelling can be of any length: the characters HFS+ ignores do not count
/// (ruling 4B-F11). One whose path is too long to keep leaves a gap.
#[test]
fn a_long_spelling_of_a_name_is_read_too() {
    let src = file("src/A.jl", "module A end\n");
    let walked = |m: Member| {
        let before = walk(tgz(&[m.clone(), src.clone()]).as_slice()).unwrap();
        let after = walk(tgz(&[src.clone(), m]).as_slice()).unwrap();
        assert_eq!(before.artifacts, after.artifacts);
        after.artifacts
    };
    let padded = |head: &str, n: usize, tail: &str| format!("{head}{}{tail}", "\u{200c}".repeat(n));
    // 134 bytes, 200 characters of name, and one byte below the bound.
    for (head, tail) in [("Artifacts", ".toml"), ("JuliaArtifacts", ".toml")] {
        for n in [40, 60, (256 - head.len() - tail.len()) / 3] {
            let name = padded(head, n, tail);
            assert!(name.len() > 128 && name.len() <= 256);
            let got = walked(file(&name, "x = 1\n"));
            assert_eq!(got.files.len(), 1, "{}", name.len());
            assert_eq!(got.files[0].path, name);
            assert_eq!(got.files[0].julia, head == "JuliaArtifacts");
            assert!(!got.more);
        }
        for n in [90, 1000] {
            let got = walked(file(&padded(head, n, tail), "x = 1\n"));
            assert_eq!((got.files.len(), got.more), (0, true), "{n}");
        }
    }
    for (path, link, selector) in [
        (padded(".pkg/select_artifacts", 60, ".jl"), false, true),
        (padded(".pkg/select_artifacts", 1000, ".jl"), false, true),
        (padded(".p", 60, "kg"), true, true),
        (padded(".p", 60, "kg"), false, false),
        (padded(".pkg/select_artifacts", 60, ".jlx"), false, false),
        (padded(".pkg/select_artifact", 60, ".jl"), false, false),
    ] {
        let m = if link {
            Member::Symlink {
                path: path.clone(),
                target: "elsewhere".into(),
            }
        } else {
            file(&path, "")
        };
        assert_eq!(walked(m).selector, selector, "{path:?}");
    }
    // Long names that are no spelling of one.
    let got = walked(file(&format!("{}.toml", "Artifacts".repeat(20)), "x"));
    assert_eq!((got.files.len(), got.more), (0, false));
}
