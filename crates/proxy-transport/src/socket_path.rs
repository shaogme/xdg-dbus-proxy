use std::{
    ffi::{CStr, CString, OsStr},
    fs::canonicalize,
    io::{Error, ErrorKind, Result},
    mem::{size_of_val, zeroed},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            ffi::OsStrExt,
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    process::id,
    sync::atomic::{AtomicU64, Ordering},
};

use libc::{
    AF_UNIX, AT_REMOVEDIR, AT_SYMLINK_NOFOLLOW, F_DUPFD_CLOEXEC, LOCK_EX, LOCK_NB, O_CLOEXEC,
    O_CREAT, O_DIRECTORY, O_NOFOLLOW, O_RDONLY, O_RDWR, S_IFDIR, S_IFMT, S_IFREG, S_IFSOCK,
    S_ISVTX, S_IWGRP, S_IWOTH, fcntl, flock, fstat, fstatat, geteuid, getsockname, mkdirat, open,
    openat, renameat, sockaddr_un, stat, unlinkat,
};
use tokio::net::UnixListener as TokioUnixListener;

#[cfg(any(not(target_os = "linux"), test))]
use libc::linkat;

#[cfg(target_os = "linux")]
use libc::{CLONE_FS, RENAME_NOREPLACE, fchdir, renameat2, socklen_t, unshare};
#[cfg(target_os = "linux")]
use std::thread;

static NEXT_PRIVATE_DIRECTORY_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PathIdentity {
    device: u64,
    inode: u64,
}

impl PathIdentity {
    pub fn device(self) -> u64 {
        self.device
    }

    pub fn inode(self) -> u64 {
        self.inode
    }
}

pub struct SocketPath {
    parent_path: PathBuf,
    name: CString,
    full_path: PathBuf,
}

struct PathCleanupGuard {
    parent: OwnedFd,
    name: CString,
    lock: OwnedFd,
    identity: PathIdentity,
    removed: bool,
}

struct PrivateDirectory {
    parent: OwnedFd,
    name: CString,
    directory: OwnedFd,
    removed: bool,
}

struct StagedSocketCleanup<'a> {
    directory_fd: i32,
    name: &'a CString,
}

pub struct BoundPath {
    listener: TokioUnixListener,
    _cleanup: PathCleanupGuard,
    identity: PathIdentity,
}

impl SocketPath {
    pub fn new(path: impl AsRef<Path>) -> Result<Self> {
        let parent_path = path
            .as_ref()
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let canonical_parent = canonicalize(parent_path)?;
        let name = path
            .as_ref()
            .file_name()
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "socket path has no file name"))?;
        let name = CString::new(name.as_bytes())
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "socket path contains a NUL byte"))?;
        if name.as_bytes().is_empty() || name.as_bytes() == b"." || name.as_bytes() == b".." {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "invalid socket file name",
            ));
        }
        let full_path = canonical_parent.join(OsStr::from_bytes(name.as_bytes()));
        let path_len = full_path.as_os_str().as_bytes().len();
        let address = unsafe { zeroed::<sockaddr_un>() };
        let maximum = size_of_val(&address.sun_path).saturating_sub(1);
        if path_len > maximum {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "Unix socket path is {path_len} bytes; platform limit is {maximum}; use a shorter path or an inherited listener FD"
                ),
            ));
        }
        Ok(Self {
            parent_path: canonical_parent,
            name,
            full_path,
        })
    }

    pub fn bind(self, remove_stale: bool) -> Result<BoundPath> {
        let parent_name = CString::new(self.parent_path.as_os_str().as_bytes()).map_err(|_| {
            Error::new(
                ErrorKind::InvalidInput,
                "socket parent path contains a NUL byte",
            )
        })?;
        let parent_fd = unsafe { open(parent_name.as_ptr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
        if parent_fd < 0 {
            return Err(Error::last_os_error());
        }
        let parent = unsafe { OwnedFd::from_raw_fd(parent_fd) };
        validate_parent_directory(parent.as_raw_fd())?;
        let lock_name = lock_file_name(&self.name)?;
        let lock_fd = unsafe {
            openat(
                parent.as_raw_fd(),
                lock_name.as_ptr(),
                O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW,
                0o600,
            )
        };
        if lock_fd < 0 {
            return Err(Error::last_os_error());
        }
        let lock = unsafe { OwnedFd::from_raw_fd(lock_fd) };
        validate_lock_file(lock.as_raw_fd())?;
        if unsafe { flock(lock.as_raw_fd(), LOCK_EX | LOCK_NB) } < 0 {
            return Err(Error::new(
                ErrorKind::AddrInUse,
                "another proxy startup holds the socket path lock",
            ));
        }
        if let Some(identity) = path_identity(parent.as_raw_fd(), &self.name)? {
            if !remove_stale {
                return Err(Error::new(
                    ErrorKind::AddrInUse,
                    "socket path already exists",
                ));
            }
            remove_verified_stale(parent.as_raw_fd(), &self.name, &self.full_path, identity)?;
        }
        #[cfg(target_os = "linux")]
        let (listener, identity) = {
            let staging = PrivateDirectory::create(parent.as_raw_fd(), "bind")?;
            let staged_name = CString::new("listener")
                .map_err(|_| Error::new(ErrorKind::InvalidInput, "invalid staging socket name"))?;
            let staged_cleanup = StagedSocketCleanup {
                directory_fd: staging.directory.as_raw_fd(),
                name: &staged_name,
            };
            let listener = bind_in_directory(staging.directory.as_raw_fd(), &staged_name)?;
            let listener_matches_name = match listener_bound_to_name(&listener, &staged_name) {
                Ok(matches) => matches,
                Err(error) => {
                    drop(listener);
                    return Err(error);
                }
            };
            if !listener_matches_name {
                drop(listener);
                return Err(Error::new(
                    ErrorKind::AddrInUse,
                    "listener FD is not bound to the private staging socket",
                ));
            }
            let identity = match socket_path_identity(staging.directory.as_raw_fd(), &staged_name) {
                Ok(identity) => identity,
                Err(error) => {
                    drop(listener);
                    return Err(error);
                }
            };
            if let Err(error) = rename_noreplace(
                staging.directory.as_raw_fd(),
                &staged_name,
                parent.as_raw_fd(),
                &self.name,
            ) {
                drop(listener);
                return Err(error);
            }
            drop(staged_cleanup);
            if path_identity(parent.as_raw_fd(), &self.name)? != Some(identity) {
                let _ = remove_path_if_identity(parent.as_raw_fd(), &self.name, identity);
                return Err(Error::new(
                    ErrorKind::AddrInUse,
                    "socket path changed while publishing the bound listener",
                ));
            }
            if let Err(error) = staging.remove_empty() {
                let _ = remove_path_if_identity(parent.as_raw_fd(), &self.name, identity);
                return Err(error);
            }
            (listener, identity)
        };
        #[cfg(not(target_os = "linux"))]
        let (listener, identity) = {
            let staging = PrivateDirectory::create(parent.as_raw_fd(), "bind")?;
            let staged_name = CString::new("listener")
                .map_err(|_| Error::new(ErrorKind::InvalidInput, "invalid staging socket name"))?;
            let staged_path = PathBuf::from(format!(
                "/dev/fd/{}/{}",
                staging.directory.as_raw_fd(),
                staged_name.to_string_lossy()
            ));
            let staged_cleanup = StagedSocketCleanup {
                directory_fd: staging.directory.as_raw_fd(),
                name: &staged_name,
            };
            let listener = UnixListener::bind(&staged_path)?;
            if !listener_bound_to_path(&listener, &staged_path)? {
                drop(listener);
                return Err(Error::new(
                    ErrorKind::AddrInUse,
                    "listener FD is not bound to the private staging socket",
                ));
            }
            let identity = socket_path_identity(staging.directory.as_raw_fd(), &staged_name)?;
            rename_noreplace(
                staging.directory.as_raw_fd(),
                &staged_name,
                parent.as_raw_fd(),
                &self.name,
            )?;
            drop(staged_cleanup);
            if path_identity(parent.as_raw_fd(), &self.name)? != Some(identity) {
                let _ = remove_path_if_identity(parent.as_raw_fd(), &self.name, identity);
                return Err(Error::new(
                    ErrorKind::AddrInUse,
                    "socket path changed while publishing the bound listener",
                ));
            }
            staging.remove_empty()?;
            (listener, identity)
        };
        let cleanup = PathCleanupGuard {
            parent,
            name: self.name,
            lock,
            identity,
            removed: false,
        };
        if !same_directory_path(&self.parent_path, cleanup.parent.as_raw_fd())? {
            drop(listener);
            drop(cleanup);
            return Err(Error::new(
                ErrorKind::AddrInUse,
                "socket parent changed during bind",
            ));
        }
        if let Err(error) = listener.set_nonblocking(true) {
            drop(cleanup);
            return Err(error);
        }
        let listener = match TokioUnixListener::from_std(listener) {
            Ok(listener) => listener,
            Err(error) => {
                drop(cleanup);
                return Err(error);
            }
        };
        Ok(BoundPath {
            listener,
            _cleanup: cleanup,
            identity,
        })
    }
}

impl PrivateDirectory {
    fn create(parent_fd: i32, purpose: &str) -> Result<Self> {
        let parent_copy = duplicate_descriptor(parent_fd)?;
        for _ in 0..128 {
            let sequence = NEXT_PRIVATE_DIRECTORY_ID.fetch_add(1, Ordering::Relaxed);
            let name =
                CString::new(format!(".xdp-{purpose}-{}-{sequence}", id())).map_err(|_| {
                    Error::new(ErrorKind::InvalidInput, "invalid private directory name")
                })?;
            if unsafe { mkdirat(parent_fd, name.as_ptr(), 0o700) } < 0 {
                let error = Error::last_os_error();
                if error.kind() == ErrorKind::AlreadyExists {
                    continue;
                }
                return Err(error);
            }
            let directory_fd = unsafe {
                openat(
                    parent_fd,
                    name.as_ptr(),
                    O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW,
                )
            };
            if directory_fd < 0 {
                let error = Error::last_os_error();
                let _ = unsafe { unlinkat(parent_fd, name.as_ptr(), AT_REMOVEDIR) };
                return Err(error);
            }
            let directory = unsafe { OwnedFd::from_raw_fd(directory_fd) };
            if let Err(error) = validate_private_directory(directory.as_raw_fd()) {
                drop(directory);
                let _ = unsafe { unlinkat(parent_fd, name.as_ptr(), AT_REMOVEDIR) };
                return Err(error);
            }
            return Ok(Self {
                parent: parent_copy,
                name,
                directory,
                removed: false,
            });
        }
        Err(Error::new(
            ErrorKind::AlreadyExists,
            "could not allocate a private socket directory",
        ))
    }

    fn remove_empty(mut self) -> Result<()> {
        if unsafe { unlinkat(self.parent.as_raw_fd(), self.name.as_ptr(), AT_REMOVEDIR) } < 0 {
            return Err(Error::last_os_error());
        }
        self.removed = true;
        Ok(())
    }
}

impl Drop for PrivateDirectory {
    fn drop(&mut self) {
        if !self.removed {
            let _ = unsafe { unlinkat(self.parent.as_raw_fd(), self.name.as_ptr(), AT_REMOVEDIR) };
        }
    }
}

impl Drop for StagedSocketCleanup<'_> {
    fn drop(&mut self) {
        let _ = unsafe { unlinkat(self.directory_fd, self.name.as_ptr(), 0) };
    }
}

fn duplicate_descriptor(descriptor: i32) -> Result<OwnedFd> {
    let duplicate = unsafe { fcntl(descriptor, F_DUPFD_CLOEXEC, 0) };
    if duplicate < 0 {
        return Err(Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(duplicate) })
}

fn validate_private_directory(directory_fd: i32) -> Result<()> {
    let mut status = unsafe { zeroed::<stat>() };
    if unsafe { fstat(directory_fd, &mut status) } < 0 {
        return Err(Error::last_os_error());
    }
    if status.st_mode & S_IFMT != S_IFDIR
        || status.st_uid != unsafe { geteuid() }
        || status.st_mode & (S_IWGRP | S_IWOTH) != 0
    {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "private socket staging directory is not owned and protected",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn rename_noreplace(
    source_directory: i32,
    source_name: &CString,
    target_directory: i32,
    target_name: &CString,
) -> Result<()> {
    if unsafe {
        renameat2(
            source_directory,
            source_name.as_ptr(),
            target_directory,
            target_name.as_ptr(),
            RENAME_NOREPLACE,
        )
    } < 0
    {
        Err(Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(any(not(target_os = "linux"), test))]
impl SocketPath {
    pub(super) fn restore_noreplace_by_link(
        source_directory: i32,
        source_name: &CString,
        target_directory: i32,
        target_name: &CString,
    ) -> Result<()> {
        if unsafe {
            linkat(
                source_directory,
                source_name.as_ptr(),
                target_directory,
                target_name.as_ptr(),
                0,
            )
        } < 0
        {
            return Err(Error::last_os_error());
        }
        if unsafe { unlinkat(source_directory, source_name.as_ptr(), 0) } < 0 {
            return Err(Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
fn rename_noreplace(
    source_directory: i32,
    source_name: &CString,
    target_directory: i32,
    target_name: &CString,
) -> Result<()> {
    SocketPath::restore_noreplace_by_link(
        source_directory,
        source_name,
        target_directory,
        target_name,
    )
}

fn move_to_private_directory(
    source_directory: i32,
    source_name: &CString,
    target_directory: i32,
    target_name: &CString,
) -> Result<()> {
    if unsafe {
        renameat(
            source_directory,
            source_name.as_ptr(),
            target_directory,
            target_name.as_ptr(),
        )
    } < 0
    {
        Err(Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn listener_bound_to_name(listener: &UnixListener, name: &CString) -> Result<bool> {
    let mut address = unsafe { zeroed::<sockaddr_un>() };
    let mut length = size_of_val(&address) as socklen_t;
    if unsafe {
        getsockname(
            listener.as_raw_fd(),
            (&mut address as *mut sockaddr_un).cast(),
            &mut length,
        )
    } < 0
    {
        return Err(Error::last_os_error());
    }
    if address.sun_family as i32 != AF_UNIX {
        return Ok(false);
    }
    let actual = unsafe { CStr::from_ptr(address.sun_path.as_ptr()) };
    Ok(actual.to_bytes() == name.as_bytes())
}

#[cfg(not(target_os = "linux"))]
fn listener_bound_to_path(listener: &UnixListener, path: &Path) -> Result<bool> {
    let mut address = unsafe { zeroed::<sockaddr_un>() };
    let mut length = size_of_val(&address) as socklen_t;
    if unsafe {
        getsockname(
            listener.as_raw_fd(),
            (&mut address as *mut sockaddr_un).cast(),
            &mut length,
        )
    } < 0
    {
        return Err(Error::last_os_error());
    }
    if address.sun_family as i32 != AF_UNIX {
        return Ok(false);
    }
    let actual = unsafe { CStr::from_ptr(address.sun_path.as_ptr()) };
    Ok(actual.to_bytes() == path.as_os_str().as_bytes())
}

fn socket_path_identity(directory_fd: i32, name: &CString) -> Result<PathIdentity> {
    let identity = path_identity(directory_fd, name)?.ok_or_else(|| {
        Error::new(
            ErrorKind::NotFound,
            "bound socket disappeared before identity capture",
        )
    })?;
    let mut status = unsafe { zeroed::<stat>() };
    if unsafe {
        fstatat(
            directory_fd,
            name.as_ptr(),
            &mut status,
            AT_SYMLINK_NOFOLLOW,
        )
    } < 0
    {
        return Err(Error::last_os_error());
    }
    if status.st_mode & S_IFMT != S_IFSOCK {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "bound listener path is not a Unix socket",
        ));
    }
    Ok(identity)
}

#[cfg(target_os = "linux")]
fn bind_in_directory(parent_fd: i32, name: &CString) -> Result<UnixListener> {
    let path = PathBuf::from(OsStr::from_bytes(name.as_bytes()));
    // Isolate cwd changes so bind resolves the name against the pinned directory only.
    match thread::scope(|scope| {
        scope
            .spawn(move || {
                if unsafe { unshare(CLONE_FS) } < 0 {
                    return Err(Error::last_os_error());
                }
                if unsafe { fchdir(parent_fd) } < 0 {
                    return Err(Error::last_os_error());
                }
                UnixListener::bind(path)
            })
            .join()
    }) {
        Ok(result) => result,
        Err(_) => Err(Error::other("socket bind worker panicked")),
    }
}

#[cfg(target_os = "linux")]
impl SocketPath {
    pub(super) fn connect_in_directory(parent_fd: i32, name: &CString) -> Result<UnixStream> {
        let path = PathBuf::from(OsStr::from_bytes(name.as_bytes()));
        match thread::scope(|scope| {
            scope
                .spawn(move || {
                    if unsafe { unshare(CLONE_FS) } < 0 {
                        return Err(Error::last_os_error());
                    }
                    if unsafe { fchdir(parent_fd) } < 0 {
                        return Err(Error::last_os_error());
                    }
                    UnixStream::connect(path)
                })
                .join()
        }) {
            Ok(result) => result,
            Err(_) => Err(Error::other("socket probe worker panicked")),
        }
    }
}

#[cfg(not(target_os = "linux"))]
impl SocketPath {
    pub(super) fn connect_in_directory(
        _parent_fd: i32,
        _name: &CString,
        path: &Path,
    ) -> Result<UnixStream> {
        UnixStream::connect(path)
    }
}

fn same_directory_path(path: &Path, parent_fd: i32) -> Result<bool> {
    let path_name = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        Error::new(
            ErrorKind::InvalidInput,
            "socket parent path contains a NUL byte",
        )
    })?;
    let path_fd = unsafe { open(path_name.as_ptr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
    if path_fd < 0 {
        return Err(Error::last_os_error());
    }
    let path_directory = unsafe { OwnedFd::from_raw_fd(path_fd) };
    Ok(fd_identity(path_directory.as_raw_fd())? == fd_identity(parent_fd)?)
}

fn fd_identity(descriptor: i32) -> Result<PathIdentity> {
    let mut status = unsafe { zeroed::<stat>() };
    if unsafe { fstat(descriptor, &mut status) } < 0 {
        return Err(Error::last_os_error());
    }
    Ok(PathIdentity {
        device: status.st_dev as u64,
        inode: status.st_ino as u64,
    })
}

impl BoundPath {
    pub(super) fn listener(&self) -> &TokioUnixListener {
        &self.listener
    }

    pub(super) fn identity(&self) -> PathIdentity {
        self.identity
    }

    pub(super) fn close(self) -> Result<()> {
        drop(self.listener);
        self._cleanup.remove()
    }
}

impl Drop for PathCleanupGuard {
    fn drop(&mut self) {
        let _still_locked = self.lock.as_raw_fd();
        if !self.removed {
            let _ = self.remove_path();
        }
    }
}

impl PathCleanupGuard {
    fn remove(mut self) -> Result<()> {
        self.remove_path()?;
        self.removed = true;
        Ok(())
    }

    fn remove_path(&mut self) -> Result<()> {
        remove_path_if_identity(self.parent.as_raw_fd(), &self.name, self.identity)
    }
}

fn remove_path_if_identity(parent_fd: i32, name: &CString, expected: PathIdentity) -> Result<()> {
    let quarantine = PrivateDirectory::create(parent_fd, "cleanup")?;
    let captured_name = CString::new("entry")
        .map_err(|_| Error::new(ErrorKind::InvalidInput, "invalid cleanup entry name"))?;
    move_to_private_directory(
        parent_fd,
        name,
        quarantine.directory.as_raw_fd(),
        &captured_name,
    )?;
    let captured = path_identity(quarantine.directory.as_raw_fd(), &captured_name)?;
    if captured != Some(expected) {
        match rename_noreplace(
            quarantine.directory.as_raw_fd(),
            &captured_name,
            parent_fd,
            name,
        ) {
            Ok(()) => {
                quarantine.remove_empty()?;
                return Err(Error::new(
                    ErrorKind::AddrInUse,
                    "socket path was replaced before cleanup",
                ));
            }
            Err(error) => {
                return Err(Error::new(
                    ErrorKind::AddrInUse,
                    format!(
                        "socket path changed during cleanup; captured entry is preserved in {}: {error}",
                        quarantine.name.to_string_lossy()
                    ),
                ));
            }
        }
    }
    if unsafe { unlinkat(quarantine.directory.as_raw_fd(), captured_name.as_ptr(), 0) } < 0 {
        return Err(Error::last_os_error());
    }
    quarantine.remove_empty()
}

fn path_identity(parent_fd: i32, name: &CString) -> Result<Option<PathIdentity>> {
    let mut status = unsafe { zeroed::<stat>() };
    let result = unsafe { fstatat(parent_fd, name.as_ptr(), &mut status, AT_SYMLINK_NOFOLLOW) };
    if result < 0 {
        let error = Error::last_os_error();
        if error.kind() == ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(error);
    }
    Ok(Some(PathIdentity {
        device: status.st_dev as u64,
        inode: status.st_ino as u64,
    }))
}

fn validate_parent_directory(parent_fd: i32) -> Result<()> {
    let mut status = unsafe { zeroed::<stat>() };
    if unsafe { fstat(parent_fd, &mut status) } < 0 {
        return Err(Error::last_os_error());
    }
    if status.st_mode & S_IFMT != S_IFDIR {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "socket parent is not a directory",
        ));
    }
    let writable_by_others = status.st_mode & (S_IWGRP | S_IWOTH) != 0;
    let sticky = status.st_mode & S_ISVTX != 0;
    if writable_by_others && !sticky {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "socket parent is writable by other users and is not sticky",
        ));
    }
    Ok(())
}

fn validate_lock_file(lock_fd: i32) -> Result<()> {
    let mut status = unsafe { zeroed::<stat>() };
    if unsafe { fstat(lock_fd, &mut status) } < 0 {
        return Err(Error::last_os_error());
    }
    if status.st_mode & S_IFMT != S_IFREG
        || status.st_uid != unsafe { geteuid() }
        || status.st_mode & (S_IWGRP | S_IWOTH) != 0
    {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "socket startup lock is not a private regular file owned by this user",
        ));
    }
    Ok(())
}

fn remove_verified_stale(
    parent_fd: i32,
    name: &CString,
    _path: &Path,
    before: PathIdentity,
) -> Result<()> {
    let mut status = unsafe { zeroed::<stat>() };
    if unsafe { fstatat(parent_fd, name.as_ptr(), &mut status, AT_SYMLINK_NOFOLLOW) } < 0 {
        return Err(Error::last_os_error());
    }
    if status.st_mode & S_IFMT != S_IFSOCK {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "existing path is not a Unix socket",
        ));
    }
    if path_identity(parent_fd, name)? != Some(before) {
        return Err(Error::new(
            ErrorKind::AddrInUse,
            "socket path changed during stale check",
        ));
    }
    #[cfg(target_os = "linux")]
    let probe = SocketPath::connect_in_directory(parent_fd, name);
    #[cfg(not(target_os = "linux"))]
    let probe = SocketPath::connect_in_directory(parent_fd, name, _path);
    match probe {
        Ok(stream) => {
            drop(stream);
            return Err(Error::new(
                ErrorKind::AddrInUse,
                "socket path is accepting connections",
            ));
        }
        Err(error) if error.kind() == ErrorKind::ConnectionRefused => {}
        Err(error) => return Err(error),
    }
    remove_path_if_identity(parent_fd, name, before)
}

fn lock_file_name(name: &CString) -> Result<CString> {
    let mut bytes = Vec::with_capacity(name.as_bytes().len() + 13);
    bytes.extend_from_slice(b".");
    bytes.extend_from_slice(name.as_bytes());
    bytes.extend_from_slice(b".proxy-lock");
    CString::new(bytes).map_err(|_| Error::new(ErrorKind::InvalidInput, "invalid lock file name"))
}

#[cfg(test)]
mod tests {
    use std::{
        ffi::CString,
        fs::{self, File},
        io::ErrorKind,
        os::{
            fd::AsRawFd,
            unix::{
                fs::MetadataExt,
                net::{UnixListener, UnixStream},
            },
        },
        path::{Path, PathBuf},
        process::id,
        sync::{Mutex, PoisonError},
        time::{SystemTime, UNIX_EPOCH},
    };

    use super::SocketPath;

    // Directory-pinned socket probes change the worker thread's filesystem context.
    static SOCKET_PATH_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn temporary_directory(label: &str) -> PathBuf {
        Path::new("/tmp").join(format!(
            "xdp-{label}-{}-{}",
            id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn existing_listener_is_preserved_even_when_stale_removal_is_enabled() {
        let _lock = SOCKET_PATH_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let directory = temporary_directory("active-socket");
        fs::create_dir(&directory).unwrap();
        let path = directory.join("proxy.sock");
        let active = UnixListener::bind(&path).unwrap();
        let Err(error) = SocketPath::new(&path).unwrap().bind(true) else {
            panic!("active listener path should be rejected");
        };
        assert_eq!(error.kind(), ErrorKind::AddrInUse);
        assert!(path.exists());
        drop(active);
        fs::remove_file(&path).unwrap();
        fs::remove_file(directory.join(".proxy.sock.proxy-lock")).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[tokio::test]
    async fn stale_listener_can_be_replaced_and_owned_path_is_cleaned() {
        let _lock = SOCKET_PATH_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let directory = temporary_directory("stale-socket");
        fs::create_dir(&directory).unwrap();
        let path = directory.join("proxy.sock");
        drop(UnixListener::bind(&path).unwrap());
        let bound = SocketPath::new(&path).unwrap().bind(true).unwrap();
        assert!(path.exists());
        let path_metadata = fs::symlink_metadata(&path).unwrap();
        assert_eq!(bound.identity().device(), path_metadata.dev());
        assert_eq!(bound.identity().inode(), path_metadata.ino());
        bound.close().unwrap();
        assert!(!path.exists());
        fs::remove_file(directory.join(".proxy.sock.proxy-lock")).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[tokio::test]
    async fn cleanup_does_not_remove_a_replacement_socket_path() {
        let _lock = SOCKET_PATH_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let directory = temporary_directory("replaced-socket");
        fs::create_dir(&directory).unwrap();
        let path = directory.join("proxy.sock");
        let bound = SocketPath::new(&path).unwrap().bind(false).unwrap();
        fs::remove_file(&path).unwrap();
        let replacement = UnixListener::bind(&path).unwrap();
        let error = bound.close().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::AddrInUse);
        assert!(path.exists());
        assert!(!fs::read_dir(&directory).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".xdp-cleanup-")
        }));
        let connected = UnixStream::connect(&path).unwrap();
        drop(connected);
        drop(replacement);
        fs::remove_file(&path).unwrap();
        fs::remove_file(directory.join(".proxy.sock.proxy-lock")).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn link_noreplace_restores_a_socket_entry_without_leaving_the_capture() {
        let _lock = SOCKET_PATH_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let directory = temporary_directory("link-restore-socket");
        fs::create_dir(&directory).unwrap();
        let target = directory.join("proxy.sock");
        let captured = directory.join("entry");
        let listener = UnixListener::bind(&target).unwrap();
        let identity = fs::symlink_metadata(&target).unwrap();
        fs::rename(&target, &captured).unwrap();
        let directory_fd = File::open(&directory).unwrap();
        let captured_name = CString::new("entry").unwrap();
        let target_name = CString::new("proxy.sock").unwrap();

        SocketPath::restore_noreplace_by_link(
            directory_fd.as_raw_fd(),
            &captured_name,
            directory_fd.as_raw_fd(),
            &target_name,
        )
        .unwrap();

        assert!(!captured.exists());
        assert_eq!(fs::symlink_metadata(&target).unwrap().ino(), identity.ino());
        let stream = UnixStream::connect(&target).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        drop(stream);
        drop(accepted);
        drop(listener);
        fs::remove_file(&target).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn socket_probe_uses_the_pinned_parent_directory() {
        let _lock = SOCKET_PATH_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let directory = temporary_directory("pinned-probe");
        let parent = directory.join("parent");
        let moved_parent = directory.join("moved-parent");
        fs::create_dir_all(&parent).unwrap();
        let pinned_socket = parent.join("proxy.sock");
        let pinned_listener = UnixListener::bind(&pinned_socket).unwrap();
        let parent_fd = File::open(&parent).unwrap();
        fs::rename(&parent, &moved_parent).unwrap();
        fs::create_dir(&parent).unwrap();
        let replacement = UnixListener::bind(parent.join("proxy.sock")).unwrap();
        pinned_listener.set_nonblocking(true).unwrap();
        replacement.set_nonblocking(true).unwrap();
        let name = CString::new("proxy.sock").unwrap();

        let pinned_connection = SocketPath::connect_in_directory(parent_fd.as_raw_fd(), &name)
            .expect("probe should connect in the directory pinned by its descriptor");
        let (pinned_accepted, _) = pinned_listener
            .accept()
            .expect("the pinned listener should receive the probe");
        assert_eq!(
            replacement.accept().unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        drop(pinned_accepted);
        drop(pinned_connection);

        let replacement_connection = UnixStream::connect(parent.join("proxy.sock")).unwrap();
        let (replacement_accepted, _) = replacement.accept().unwrap();
        drop(replacement_accepted);
        drop(replacement_connection);
        drop(pinned_listener);
        drop(replacement);

        fs::remove_file(moved_parent.join("proxy.sock")).unwrap();
        fs::remove_file(parent.join("proxy.sock")).unwrap();
        fs::remove_dir(moved_parent).unwrap();
        fs::remove_dir(parent).unwrap();
        fs::remove_dir(directory).unwrap();
    }
}
