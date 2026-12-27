//! Reads the os-release file of the running OS.
//!
//! os-release(5) tells readers to try `/etc/os-release` first and then
//! `/usr/lib/os-release`. avocadoctl tries `/usr/lib/os-release` first, on
//! purpose. On Avocado OS, `/etc/os-release` is a symlink to
//! `../usr/lib/os-release`, but systemd-confext merges extensions over `/etc`,
//! so a merged configuration extension can replace `/etc/os-release` with its
//! own file. systemd-sysext refuses an extension that contains
//! `usr/lib/os-release`, so `/usr/lib/os-release` always comes from the OS.
//! avocado-cli writes `AVOCADO_OS_BUILD_ID` only into that file.
//!
//! When `/usr/lib/os-release` does not exist, the read falls back to
//! `/etc/os-release` with a warning. OE-core's os-release recipe installs
//! `/usr/lib/os-release`, so no Avocado image needs the fallback. It is there
//! so that an unusual image reads the same file as older avocadoctl did.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// The os-release file of the OS, relative to the root.
const OS_RELEASE: &str = "usr/lib/os-release";

/// The fallback, relative to the root. A configuration extension can replace it.
const ETC_OS_RELEASE: &str = "etc/os-release";

/// Where the rootfs is mounted while the initrd runs.
const INITRD_SYSROOT: &str = "sysroot";

fn rootfs_in(root: &Path, in_initrd: bool) -> PathBuf {
    if in_initrd {
        root.join(INITRD_SYSROOT)
    } else {
        root.to_path_buf()
    }
}

/// The os-release file of the running rootfs under `root`. In the initrd the
/// rootfs is mounted at `/sysroot`, so the file is read from there.
pub(crate) fn path_in(root: &Path, in_initrd: bool) -> PathBuf {
    rootfs_in(root, in_initrd).join(OS_RELEASE)
}

/// The contents of the rootfs os-release file under `root`: `usr/lib/os-release`,
/// or `etc/os-release` with a warning when `usr/lib/os-release` does not exist.
/// A missing key is not a reason to read `etc/os-release`.
pub(crate) fn read_in(root: &Path, in_initrd: bool) -> io::Result<String> {
    let rootfs = rootfs_in(root, in_initrd);
    let primary = rootfs.join(OS_RELEASE);
    match fs::read_to_string(&primary) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // Warn only when the fallback is used: in the initrd before
            // /sysroot is mounted neither file exists, as before.
            let fallback = rootfs.join(ETC_OS_RELEASE);
            let contents = fs::read_to_string(&fallback)?;
            eprintln!(
                "Warning: {} does not exist, read {} instead. A merged configuration \
                 extension can replace that file.",
                primary.display(),
                fallback.display()
            );
            Ok(contents)
        }
        other => other,
    }
}

/// The value of `field` in the rootfs os-release file under `root`, or `None`
/// when the file cannot be read or has no value for `field`.
pub(crate) fn field_in(root: &Path, in_initrd: bool, field: &str) -> Option<String> {
    let contents = read_in(root, in_initrd).ok()?;
    crate::os_update::parse_os_release_field(&contents, field).map(str::to_string)
}

/// The value of `field` in the os-release file of the running rootfs.
pub(crate) fn field(field: &str) -> Option<String> {
    field_in(
        Path::new("/"),
        crate::commands::image_adaptor::is_running_in_initrd(),
        field,
    )
}

/// Fake roots for the compatibility tests. Each one is an image layout that
/// exists on devices, or the bug case.
#[cfg(test)]
pub(crate) mod test_support {
    use std::fs;
    use std::path::{Path, PathBuf};

    /// `/usr/lib/os-release` as avocado-cli builds it.
    pub(crate) const OS: &str = "ID=avocado\nVERSION_ID=2.0\nAVOCADO_OS_BUILD_ID=real-build\n";

    /// `/usr/lib/os-release` of an image built before avocado-cli wrote
    /// `AVOCADO_OS_BUILD_ID` (before 2026-03-09).
    pub(crate) const OS_NO_KEY: &str = "ID=avocado\nVERSION_ID=2.0\n";

    /// The file that a merged configuration extension puts at `/etc/os-release`.
    pub(crate) const EXTENSION: &str =
        "ID=avocado\nVERSION_ID=9.9\nAVOCADO_OS_BUILD_ID=extension-build\n";

    /// The image layouts of the compatibility matrix.
    #[derive(Clone, Copy, Debug)]
    pub(crate) enum Layout {
        /// The key only in `/usr/lib/os-release`, no `/etc/os-release`.
        KeyOnlyInUsrLib,
        /// No key anywhere: an image built before 2026-03-09.
        NoKey,
        /// Today's images: `/etc/os-release` is a symlink to `../usr/lib/os-release`.
        EtcSymlink,
        /// No `/usr/lib/os-release`, a regular `/etc/os-release`: the fallback.
        NoUsrLib,
        /// The bug: a merged confext put a regular file with other values at
        /// `/etc/os-release`.
        ConfextOverlay,
    }

    impl Layout {
        pub(crate) const ALL: [Layout; 5] = [
            Layout::KeyOnlyInUsrLib,
            Layout::NoKey,
            Layout::EtcSymlink,
            Layout::NoUsrLib,
            Layout::ConfextOverlay,
        ];

        /// The `AVOCADO_OS_BUILD_ID` that avocadoctl must read.
        pub(crate) fn expected_build_id(self) -> Option<&'static str> {
            match self {
                Layout::NoKey => None,
                _ => Some("real-build"),
            }
        }
    }

    /// Make `layout` under `root`. With `in_initrd`, the files go under
    /// `sysroot/`, where the initrd mounts the rootfs.
    pub(crate) fn make_root(root: &Path, in_initrd: bool, layout: Layout) {
        let base: PathBuf = if in_initrd {
            root.join("sysroot")
        } else {
            root.to_path_buf()
        };
        fs::create_dir_all(base.join("etc")).unwrap();
        fs::create_dir_all(base.join("usr/lib")).unwrap();
        let usr = base.join("usr/lib/os-release");
        let etc = base.join("etc").join("os-release");
        match layout {
            Layout::KeyOnlyInUsrLib => fs::write(usr, OS).unwrap(),
            Layout::NoKey => {
                fs::write(usr, OS_NO_KEY).unwrap();
                std::os::unix::fs::symlink("../usr/lib/os-release", etc).unwrap();
            }
            Layout::EtcSymlink => {
                fs::write(usr, OS).unwrap();
                std::os::unix::fs::symlink("../usr/lib/os-release", etc).unwrap();
            }
            Layout::NoUsrLib => fs::write(etc, OS).unwrap(),
            Layout::ConfextOverlay => {
                fs::write(usr, OS).unwrap();
                fs::write(etc, EXTENSION).unwrap();
            }
        }
    }

    /// The bug case.
    pub(crate) fn overlaid_root(root: &Path, in_initrd: bool) {
        make_root(root, in_initrd, Layout::ConfextOverlay);
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{make_root, overlaid_root, Layout};
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn path_is_usr_lib_on_the_host_and_under_sysroot_in_the_initrd() {
        let root = Path::new("/");
        assert_eq!(path_in(root, false), Path::new("/usr/lib/os-release"));
        assert_eq!(
            path_in(root, true),
            Path::new("/sysroot/usr/lib/os-release")
        );
    }

    #[test]
    fn compatibility_matrix_build_id() {
        for in_initrd in [false, true] {
            for layout in Layout::ALL {
                let tmp = TempDir::new().unwrap();
                make_root(tmp.path(), in_initrd, layout);
                assert_eq!(
                    field_in(tmp.path(), in_initrd, "AVOCADO_OS_BUILD_ID").as_deref(),
                    layout.expected_build_id(),
                    "{layout:?} in_initrd={in_initrd}"
                );
            }
        }
    }

    #[test]
    fn a_confext_os_release_in_etc_is_not_read() {
        for in_initrd in [false, true] {
            let tmp = TempDir::new().unwrap();
            overlaid_root(tmp.path(), in_initrd);
            assert_eq!(
                field_in(tmp.path(), in_initrd, "VERSION_ID").as_deref(),
                Some("2.0"),
                "in_initrd={in_initrd}"
            );
        }
    }

    #[test]
    fn no_file_at_all_is_an_error() {
        let tmp = TempDir::new().unwrap();
        assert!(read_in(tmp.path(), false).is_err());
        assert_eq!(field_in(tmp.path(), false, "AVOCADO_OS_BUILD_ID"), None);
    }

    /// Every read of the rootfs os-release goes through this module. A new
    /// read of `/etc/os-release` anywhere else in the crate fails here.
    #[test]
    fn no_other_source_file_reads_etc_os_release() {
        let needle = concat!("etc/", "os-release\"");
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let this_file = src.join("os_release.rs");
        let mut offenders = Vec::new();
        let mut dirs = vec![src];
        while let Some(dir) = dirs.pop() {
            for entry in fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path != this_file
                    && path.extension().is_some_and(|e| e == "rs")
                    && fs::read_to_string(&path)
                        .unwrap()
                        .lines()
                        .any(|l| l.contains(needle) && !l.trim_start().starts_with("//"))
                {
                    offenders.push(path);
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "read os-release through crate::os_release, not {needle}: {offenders:?}"
        );
    }
}
