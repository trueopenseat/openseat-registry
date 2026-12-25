//! What a target's name says of the host that builds it (E06 story 6.5):
//! its container platform and its distribution's package manager.
//!
//! A build runs only where three platforms are one: the target's, the
//! host's (its kernel and its engine; checked when the runner starts) and
//! the image's (checked after each pull). There is no way to turn that
//! off: an emulated build is never what a target's name promises.

use crate::{SYSREQS_BROKEN, SYSREQS_CREATED, SYSREQS_MANIFEST, SYSREQS_UNRESOLVED};

/// The container platform of x86_64 targets, as podman and image
/// manifests spell it.
pub const AMD64: &str = "linux/amd64";
/// The container platform of arm64 targets.
pub const ARM64: &str = "linux/arm64";

/// The container platform of a machine as the kernel (`uname -m`) or an
/// engine names it: `x86_64` and `amd64` are one, `aarch64` and `arm64`
/// are one.
pub fn platform_of(os: &str, machine: &str) -> String {
    let arch = match machine {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    format!("{}/{arch}", os.to_ascii_lowercase())
}

/// This host's platform, as its kernel says it.
pub fn system_platform() -> Result<String, String> {
    let u = nix::sys::utsname::uname().map_err(|e| format!("uname: {e}"))?;
    Ok(platform_of(
        &u.sysname().to_string_lossy(),
        &u.machine().to_string_lossy(),
    ))
}

/// A target this runner knows how to build.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub platform: &'static str,
    pub packages: PackageManager,
}

impl Target {
    /// `ubuntu-24.04-x86_64`, `rhel-9-arm64` and so on; the eight names the
    /// registry takes (a test in registry-server holds the two equal).
    pub fn parse(name: &str) -> Result<Self, String> {
        let unknown = || format!("target `{name}` is not built by this runner");
        let (distro, arch) = name.rsplit_once('-').ok_or_else(unknown)?;
        let platform = match arch {
            "x86_64" => AMD64,
            "arm64" => ARM64,
            _ => return Err(unknown()),
        };
        let packages = match distro {
            "ubuntu-24.04" | "ubuntu-22.04" => PackageManager::Apt,
            "rhel-9" => PackageManager::Dnf { builder: "crb" },
            "rhel-8" => PackageManager::Dnf {
                builder: "powertools",
            },
            _ => return Err(unknown()),
        };
        Ok(Self { platform, packages })
    }
}

/// The package manager that installs a target's system requirements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageManager {
    /// Ubuntu.
    Apt,
    /// Rocky Linux, for the `rhel-*` targets: with EPEL and the repository
    /// of development packages (`builder`), which the vendored rules'
    /// packages come from and the images leave off (`dnf repolist` in the
    /// pinned images, 2026-12-24: appstream, baseos and extras). The
    /// commands of the rules themselves are never run.
    Dnf { builder: &'static str },
}

impl PackageManager {
    /// The system-requirements script: refresh, dry run, install, record.
    /// Exits 90 when the archive could not be read, [`SYSREQS_UNRESOLVED`]
    /// when the distribution has no such package, [`SYSREQS_BROKEN`] when
    /// it has them but the set does not install (dnf only: apt's dry run
    /// does not tell the two apart), 92 when the install or the record
    /// failed. `list` holds plain package names only (the caller refuses
    /// others).
    ///
    /// The package manager's environment is set in here, never as the
    /// container's: `podman commit` writes a container's environment into
    /// the image, and the build that runs in it would get it too (a C
    /// locale: R reads a package's UTF-8 sources wrongly).
    pub fn script(self, list: &str) -> String {
        match self {
            PackageManager::Apt => format!(
                "export DEBIAN_FRONTEND=noninteractive\n\
                 apt-get update -qq || exit 90\n\
                 apt-get install -s --no-install-recommends {list} >/dev/null || exit {SYSREQS_UNRESOLVED}\n\
                 apt-get install -y --no-install-recommends {list} || exit 92\n\
                 date +%s > {SYSREQS_CREATED} && dpkg-query -W > {SYSREQS_MANIFEST} || exit 92\n"
            ),
            // `--assumeno` exits 1 whether the packages resolve or not, so
            // the answer is in its output, in English (`LC_ALL=C`). It reads the cached metadata
            // only (`-C`), so no archive can fail it; and a set that does
            // not resolve for another reason than a missing name (EPEL and
            // Rocky out of step after a minor release) is retried, never
            // recorded as the package's failure. EPEL is named, so an image
            // that has it installed but switched off is no different.
            PackageManager::Dnf { builder } => format!(
                "export LC_ALL=C\n\
                 pm=\"dnf --enablerepo=epel --enablerepo={builder} --setopt=install_weak_deps=False\"\n\
                 rpm -q epel-release >/dev/null || dnf install -y -q epel-release || exit 90\n\
                 $pm makecache -q || exit 90\n\
                 if ! plan=$($pm -C install --assumeno {list} 2>&1); then\n\
                 case \"$plan\" in\n\
                 *\"Operation aborted\"*) ;;\n\
                 *\"Unable to find a match\"*) echo \"$plan\"; exit {SYSREQS_UNRESOLVED} ;;\n\
                 *) echo \"$plan\"; exit {SYSREQS_BROKEN} ;;\n\
                 esac\n\
                 fi\n\
                 $pm install -y {list} || exit 92\n\
                 dnf clean all -q\n\
                 date +%s > {SYSREQS_CREATED} && rpm -qa --qf '%{{NAME}}\\t%{{EVR}}\\n' > {SYSREQS_MANIFEST} || exit 92\n"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn a_targets_name_gives_its_platform_and_package_manager() {
        for (name, platform, packages) in [
            ("ubuntu-24.04-x86_64", AMD64, PackageManager::Apt),
            ("ubuntu-22.04-arm64", ARM64, PackageManager::Apt),
            (
                "rhel-9-x86_64",
                AMD64,
                PackageManager::Dnf { builder: "crb" },
            ),
            (
                "rhel-8-arm64",
                ARM64,
                PackageManager::Dnf {
                    builder: "powertools",
                },
            ),
        ] {
            assert_eq!(Target::parse(name).unwrap(), Target { platform, packages });
        }
        for bad in ["debian-12-x86_64", "rhel-9", "rhel-9-s390x", "t"] {
            assert!(Target::parse(bad).unwrap_err().contains(bad));
        }
    }

    #[test]
    fn a_platform_has_one_spelling() {
        assert_eq!(platform_of("Linux", "x86_64"), AMD64);
        assert_eq!(platform_of("linux", "aarch64"), ARM64);
        assert_eq!(platform_of("linux", "arm64"), ARM64);
        assert_eq!(platform_of("linux", "s390x"), "linux/s390x");
        assert!(system_platform().unwrap().starts_with("linux/"));
    }

    /// Runs the dnf script with stand-ins for `dnf` and `rpm` that log what
    /// they are asked and answer as Rocky's do (exit codes and messages as
    /// seen in the pinned images): the exit code, the calls, the record.
    fn dnf_run(epel: bool, missing: &str, failing: &str) -> (i32, String, String) {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let program = |name: &str, body: &str| {
            // Written by a child shell (see `engine`'s `fake_cli`: ETXTBSY).
            let mut sh = std::process::Command::new("/bin/sh")
                .args(["-c", "cat >\"$0\" && chmod 755 \"$0\""])
                .arg(d.join(name))
                .stdin(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let text = format!("#!/bin/sh\n{body}");
            sh.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
            assert!(sh.wait().unwrap().success());
        };
        program(
            "dnf",
            &format!(
                "echo \"dnf $*\" >> {0}/calls\n\
                 [ \"$LC_ALL\" = C ] || exit 9\n\
                 case \"$*\" in\n\
                 {failing}\n\
                 *--assumeno*{missing}*) echo 'Error: Unable to find a match: x'; exit 1 ;;\n\
                 *--assumeno*) echo 'Operation aborted.'; exit 1 ;;\n\
                 esac\n",
                d.display()
            ),
        );
        program(
            "rpm",
            &format!(
                "case \"$1\" in\n-q) exit {} ;;\nesac\n[ \"$3\" = '%{{NAME}}\\t%{{EVR}}\\n' ] || exit 9\nprintf 'glibc\\t2.34-1.el9\\nlibxml2-devel\\t2.9.13-9.el9\\n'\n",
                i32::from(!epel)
            ),
        );
        let script = PackageManager::Dnf { builder: "crb" }
            .script("libxml2-devel udunits2-devel")
            .replace(SYSREQS_CREATED, &d.join("created").display().to_string())
            .replace(SYSREQS_MANIFEST, &d.join("manifest").display().to_string());
        let out = std::process::Command::new("sh")
            .args(["-c", &script])
            .env(
                "PATH",
                format!("{}:{}", d.display(), std::env::var("PATH").unwrap()),
            )
            .output()
            .unwrap();
        let read = |n: &str| std::fs::read_to_string(d.join(n)).unwrap_or_default();
        (out.status.code().unwrap(), read("calls"), read("manifest"))
    }

    #[test]
    fn the_dnf_phase_enables_epel_and_the_builder_repository() {
        let (code, calls, manifest) = dnf_run(false, "NONE", "");
        assert_eq!(code, 0, "{calls}");
        let on = "dnf --enablerepo=epel --enablerepo=crb --setopt=install_weak_deps=False";
        let list = "libxml2-devel udunits2-devel";
        assert_eq!(
            calls.lines().collect::<Vec<_>>(),
            [
                "dnf install -y -q epel-release",
                &format!("{on} makecache -q"),
                &format!("{on} -C install --assumeno {list}"),
                &format!("{on} install -y {list}"),
                "dnf clean all -q",
            ]
        );
        assert_eq!(manifest, "glibc\t2.34-1.el9\nlibxml2-devel\t2.9.13-9.el9\n");
        // An image that has EPEL already installs it no second time.
        let (code, calls, _) = dnf_run(true, "NONE", "");
        assert_eq!(code, 0);
        assert!(!calls.contains("epel-release"), "{calls}");
    }

    /// Only a name the distribution does not have is the package's failure.
    #[test]
    fn the_dnf_phase_exits_tell_the_archive_from_the_package() {
        for (epel, missing, failing, code) in [
            (true, "udunits2-devel", "", SYSREQS_UNRESOLVED),
            (false, "NONE", "*epel-release*) exit 1 ;;", 90),
            (true, "NONE", "*makecache*) exit 1 ;;", 90),
            // Resolution failed, but no name is missing.
            (
                true,
                "NONE",
                "*--assumeno*) echo 'Error: nothing provides libudunits2.so.0'; exit 1 ;;",
                SYSREQS_BROKEN,
            ),
            (
                true,
                "NONE",
                "*--assumeno*) echo 'Nothing to do.'; exit 0 ;;",
                0,
            ),
            (true, "NONE", "*'install -y lib'*) exit 1 ;;", 92),
        ] {
            let (got, calls, manifest) = dnf_run(epel, missing, failing);
            assert_eq!(got, code, "missing {missing}, failing {failing}: {calls}");
            assert_eq!(manifest.is_empty(), code != 0, "{failing}");
        }
    }
}
