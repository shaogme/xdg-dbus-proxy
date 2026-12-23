use std::{
    io::{Error, ErrorKind, Result},
    mem::zeroed,
    os::fd::{AsFd, AsRawFd, RawFd},
    path::{Path, PathBuf},
};

use libc::{fstat, stat};
use tokio::net::{UnixListener, UnixStream};

use crate::{
    activation::{ActivatedListeners, ListenerFd},
    ancillary::PeerCredentials,
    socket_path::{BoundPath, PathIdentity, SocketPath},
};

pub enum Listener {
    Path(BoundPath),
    Inherited {
        name: Option<String>,
        socket: UnixListener,
    },
}

impl Listener {
    pub fn bind_path(path: impl AsRef<Path>, remove_stale: bool) -> Result<Self> {
        let socket_path = SocketPath::new(path)?;
        Ok(Self::Path(socket_path.bind(remove_stale)?))
    }

    pub fn from_fd(raw_fd: RawFd) -> Result<Self> {
        Ok(Self::Inherited {
            name: None,
            socket: ListenerFd::duplicate(raw_fd)?.into_listener()?,
        })
    }

    pub fn from_activation(fd: ListenerFd) -> Result<Self> {
        let name = fd.name().map(str::to_owned);
        Ok(Self::Inherited {
            name,
            socket: fd.into_listener()?,
        })
    }

    fn from_socket(name: Option<String>, socket: UnixListener) -> Self {
        Self::Inherited { name, socket }
    }

    pub fn from_named_socket(name: Option<String>, socket: UnixListener) -> Self {
        Self::from_socket(name, socket)
    }

    pub async fn accept(&self) -> Result<UnixStream> {
        let (stream, _) = match self {
            Self::Path(bound) => bound.listener().accept().await?,
            Self::Inherited { socket, .. } => socket.accept().await?,
        };
        Ok(stream)
    }

    pub async fn accept_with_credentials(&self) -> Result<(UnixStream, PeerCredentials)> {
        let stream = self.accept().await?;
        let credentials = PeerCredentials::read(stream.as_fd())?;
        Ok((stream, credentials))
    }

    pub fn name(&self) -> Option<&str> {
        match self {
            Self::Path(_) => None,
            Self::Inherited { name, .. } => name.as_deref(),
        }
    }

    pub fn is_inherited(&self) -> bool {
        matches!(self, Self::Inherited { .. })
    }

    pub fn path_identity(&self) -> Option<PathIdentity> {
        match self {
            Self::Path(bound) => Some(bound.identity()),
            Self::Inherited { .. } => None,
        }
    }

    pub fn socket_identity(&self) -> Result<Option<(u64, u64)>> {
        let Self::Inherited { socket, .. } = self else {
            return Ok(None);
        };
        let mut status = unsafe { zeroed::<stat>() };
        if unsafe { fstat(socket.as_raw_fd(), &mut status) } < 0 {
            return Err(Error::last_os_error());
        }
        Ok(Some((status.st_dev as u64, status.st_ino as u64)))
    }

    pub fn close(self) -> Result<()> {
        match self {
            Self::Path(bound) => bound.close(),
            Self::Inherited { socket, .. } => {
                drop(socket);
                Ok(())
            }
        }
    }
}

pub struct PathListenerSpec {
    pub path: PathBuf,
    pub remove_stale: bool,
}

pub struct ListenerSet {
    listeners: Vec<Listener>,
}

impl ListenerSet {
    pub fn bind_paths(specifications: Vec<PathListenerSpec>) -> Result<Self> {
        if specifications.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "at least one listener is required",
            ));
        }
        let mut listeners = Vec::with_capacity(specifications.len());
        for specification in specifications {
            listeners.push(Listener::bind_path(
                specification.path,
                specification.remove_stale,
            )?);
        }
        Ok(Self { listeners })
    }

    pub fn from_activation(activated: ActivatedListeners) -> Result<Self> {
        if activated.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "systemd activation supplied no listeners",
            ));
        }
        let listeners = activated
            .into_listeners()?
            .into_iter()
            .map(|(name, socket)| Listener::from_socket(name, socket))
            .collect::<Vec<_>>();
        Ok(Self { listeners })
    }

    pub fn from_fds(descriptors: &[RawFd]) -> Result<Self> {
        if descriptors.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "at least one listener FD is required",
            ));
        }
        let listeners = descriptors
            .iter()
            .copied()
            .map(Listener::from_fd)
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { listeners })
    }

    pub fn len(&self) -> usize {
        self.listeners.len()
    }

    pub fn is_empty(&self) -> bool {
        self.listeners.is_empty()
    }

    pub fn get(&self, index: usize) -> Option<&Listener> {
        self.listeners.get(index)
    }

    pub fn close_all(self) -> Result<()> {
        let mut first_error = None;
        for listener in self.listeners {
            if let Err(error) = listener.close() {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}
