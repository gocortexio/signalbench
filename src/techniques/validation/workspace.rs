//! Descriptor-relative, session-owned storage. No path supplied by a child is
//! accepted, and no pre-existing directory becomes a simulation workspace.
use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

fn name(value: &str) -> io::Result<CString> {
    CString::new(value).map_err(|_| io::Error::other("NUL in path"))
}

fn components(path: &Path) -> io::Result<Vec<String>> {
    if path
        .components()
        .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
        || path
            .as_os_str()
            .to_string_lossy()
            .split('/')
            .any(|c| c == ".")
    {
        return Err(io::Error::other("dot or parent path component refused"));
    }
    path.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(
                s.to_str()
                    .map(str::to_owned)
                    .ok_or_else(|| io::Error::other("non-UTF8 path refused")),
            ),
            _ => None,
        })
        .collect()
}

fn open_dir(parent: &File, component: &str) -> io::Result<File> {
    let c = name(component)?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn absolute_dir(path: &Path) -> io::Result<File> {
    if !path.is_absolute() {
        return Err(io::Error::other("workspace parent must be absolute"));
    }
    let mut dir = File::open("/")?;
    for c in components(path)? {
        dir = open_dir(&dir, &c)?;
    }
    Ok(dir)
}

#[derive(Serialize, Deserialize)]
struct Identity {
    run_id: String,
    device: u64,
    inode: u64,
    uid: u32,
}

pub struct Workspace {
    pub path: PathBuf,
    pub run_id: String,
    dir: File,
    pub filesystem: i64,
}

impl Workspace {
    pub fn create(parent: &Path, require_disk: bool) -> io::Result<Self> {
        if parent == Path::new("/")
            || [
                "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/proc", "/sys",
                "/dev", "/run",
            ]
            .iter()
            .any(|p| parent.starts_with(p))
            || crate::safety::destructive_write::is_protected_path(parent)
        {
            return Err(io::Error::other("protected workspace parent refused"));
        }
        let parent_fd = absolute_dir(parent)?;
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatfs(parent_fd.as_raw_fd(), &mut stat) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let filesystem = stat.f_type as i64;
        // Local filesystem support is not proof of Cortex monitoring.
        if require_disk && !matches!(filesystem, 0xef53 | 0x58465342 | 0x9123683e) {
            return Err(io::Error::other("explicit ransomware workspace requires ext4, XFS or Btrfs; monitoring must be verified separately"));
        }
        let run_id = uuid::Uuid::new_v4().simple().to_string();
        Self::create_named(parent, &parent_fd, &run_id, filesystem).map_err(|e|
            io::Error::other(format!("initialisation at {} failed; inspect this session path for remaining artefacts: {e}", parent.join(format!("signalbench-lab-{run_id}")).display())))
    }

    fn create_named(
        parent: &Path,
        parent_fd: &File,
        run_id: &str,
        filesystem: i64,
    ) -> io::Result<Self> {
        let leaf = format!("signalbench-lab-{run_id}");
        let c = name(&leaf)?;
        if unsafe { libc::mkdirat(parent_fd.as_raw_fd(), c.as_ptr(), 0o700) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let dir = open_dir(parent_fd, &leaf)?;
        let meta = dir.metadata()?;
        let ws = Self {
            path: parent.join(leaf),
            run_id: run_id.into(),
            dir,
            filesystem,
        };
        let identity = Identity {
            run_id: run_id.into(),
            device: meta.dev(),
            inode: meta.ino(),
            uid: meta.uid(),
        };
        ws.create_file("owner.json", &serde_json::to_vec(&identity)?)?;
        ws.mkdir("data")?;
        Ok(ws)
    }

    pub fn open(path: &Path) -> io::Result<Self> {
        let leaf = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| io::Error::other("invalid workspace name"))?;
        let run_id = leaf
            .strip_prefix("signalbench-lab-")
            .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| io::Error::other("not a session workspace"))?
            .to_owned();
        let dir = absolute_dir(path)?;
        let meta = dir.metadata()?;
        if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
            return Err(io::Error::other("workspace owner or permissions changed"));
        }
        let ws = Self {
            path: path.into(),
            run_id,
            dir,
            filesystem: 0,
        };
        let identity: Identity = serde_json::from_slice(&ws.read("owner.json")?)?;
        if identity.run_id != ws.run_id
            || identity.device != meta.dev()
            || identity.inode != meta.ino()
            || identity.uid != meta.uid()
        {
            return Err(io::Error::other("workspace identity mismatch"));
        }
        Ok(ws)
    }

    fn parent(&self, relative: &str) -> io::Result<(File, CString)> {
        let path = Path::new(relative);
        if path.is_absolute() {
            return Err(io::Error::other("absolute child path refused"));
        }
        let mut parts = components(path)?;
        let last = parts
            .pop()
            .ok_or_else(|| io::Error::other("empty child path"))?;
        let mut dir = self.dir.try_clone()?;
        for c in parts {
            dir = open_dir(&dir, &c)?;
        }
        Ok((dir, name(&last)?))
    }

    pub fn mkdir(&self, relative: &str) -> io::Result<()> {
        let (dir, c) = self.parent(relative)?;
        if unsafe { libc::mkdirat(dir.as_raw_fd(), c.as_ptr(), 0o700) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn file(&self, relative: &str, flags: i32) -> io::Result<File> {
        let (dir, c) = self.parent(relative)?;
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                c.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                0o600,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let meta = file.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 || meta.uid() != unsafe { libc::geteuid() } {
            return Err(io::Error::other(
                "non-regular, linked or foreign file refused",
            ));
        }
        Ok(file)
    }

    pub fn create_file(&self, relative: &str, bytes: &[u8]) -> io::Result<()> {
        let mut f = self.file(relative, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
        f.write_all(bytes)?;
        f.sync_all()
    }

    pub fn read(&self, relative: &str) -> io::Result<Vec<u8>> {
        let f = self.file(relative, libc::O_RDONLY)?;
        let mut bytes = Vec::new();
        f.take(4 * 1024 * 1024).read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    pub fn overwrite(&self, relative: &str, bytes: &[u8]) -> io::Result<()> {
        // Open without O_TRUNC, validate first; never truncate a foreign hardlink.
        let mut f = self.file(relative, libc::O_WRONLY)?;
        f.set_len(0)?;
        f.write_all(bytes)
    }

    pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let (a, source) = self.parent(from)?;
        let (b, dest) = self.parent(to)?;
        // RENAME_NOREPLACE prevents replacing any pre-existing destination.
        if unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                a.as_raw_fd(),
                source.as_ptr(),
                b.as_raw_fd(),
                dest.as_ptr(),
                1,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn save_record<T: Serialize>(&self, record: &T) -> io::Result<()> {
        let temp = format!("record-{}.tmp", uuid::Uuid::new_v4().simple());
        let (dir, source) = self.parent(&temp)?;
        let saved = self
            .create_file(&temp, &serde_json::to_vec_pretty(record)?)
            .and_then(|()| self.replace_record(&dir, &source));
        if saved.is_err() {
            // part of a record, on the disk that is full
            unsafe { libc::unlinkat(dir.as_raw_fd(), source.as_ptr(), 0) };
        }
        saved
    }

    fn replace_record(&self, dir: &File, source: &CStr) -> io::Result<()> {
        let dest = name("evidence.json")?;
        // Atomic replacement replaces a directory entry, never follows a symlink.
        if unsafe {
            libc::renameat(
                dir.as_raw_fd(),
                source.as_ptr(),
                self.dir.as_raw_fd(),
                dest.as_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        self.dir.sync_all()
    }

    pub fn data_dir(&self) -> io::Result<File> {
        open_dir(&self.dir, "data")
    }

    pub fn cleanup_data(&self) -> io::Result<()> {
        match self.data_dir() {
            Ok(dir) => {
                empty_dir(&dir)?;
                let c = name("data")?;
                if unsafe { libc::unlinkat(self.dir.as_raw_fd(), c.as_ptr(), libc::AT_REMOVEDIR) }
                    != 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

fn empty_dir(dir: &File) -> io::Result<()> {
    let duplicate = dir.try_clone()?;
    // fdopendir owns the descriptor after success.
    use std::os::fd::IntoRawFd;
    let fd = duplicate.into_raw_fd();
    let stream = unsafe { libc::fdopendir(fd) };
    if stream.is_null() {
        unsafe {
            libc::close(fd);
        }
        return Err(io::Error::last_os_error());
    }
    struct Stream(*mut libc::DIR);
    impl Drop for Stream {
        fn drop(&mut self) {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    let _stream = Stream(stream);
    loop {
        // Reset errno so end-of-directory is distinguishable from read failure.
        unsafe {
            *libc::__errno_location() = 0;
        }
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            let errno = io::Error::last_os_error();
            return if errno.raw_os_error() == Some(0) {
                Ok(())
            } else {
                Err(errno)
            };
        }
        let c = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if c.to_bytes() == b"." || c.to_bytes() == b".." {
            continue;
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let is_dir = st.st_mode & libc::S_IFMT == libc::S_IFDIR;
        let is_file = st.st_mode & libc::S_IFMT == libc::S_IFREG;
        if (!is_dir && !is_file) || st.st_uid != unsafe { libc::geteuid() } {
            return Err(io::Error::other(
                "cleanup refused foreign file or symlink; inspect remaining data",
            ));
        }
        if is_dir {
            let child = open_dir(dir, c.to_str().map_err(io::Error::other)?)?;
            empty_dir(&child)?;
        }
        if unsafe {
            libc::unlinkat(
                dir.as_raw_fd(),
                c.as_ptr(),
                if is_dir { libc::AT_REMOVEDIR } else { 0 },
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
}
