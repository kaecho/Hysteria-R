//! Client UDP socket options: bind to a device, set a firewall mark, or hand
//! the socket file descriptor to an external process over a Unix socket.
//!
//! These mirror upstream Hysteria's `quic.sockopts`. They are Linux-only; on
//! other platforms any configured option is rejected during validation.

use std::{io, net::SocketAddr};

#[cfg(target_os = "linux")]
use std::time::Duration;

#[cfg(not(target_os = "linux"))]
use anyhow::bail;
use anyhow::{Result, ensure};

use crate::config::Sockopts;

#[cfg(target_os = "linux")]
const FD_CONTROL_TIMEOUT: Duration = Duration::from_secs(3);

/// Validate options without touching the network.
pub fn validate(cfg: &Sockopts) -> Result<()> {
    if let Some(iface) = &cfg.bind_interface {
        ensure!(!iface.is_empty(), "quic.sockopts.bindInterface is empty");
        ensure!(!iface.contains('\0'), "invalid bindInterface");
    }
    #[cfg(not(target_os = "linux"))]
    if cfg.bind_interface.is_some() || cfg.fwmark.is_some() || cfg.fd_control_unix_socket.is_some()
    {
        bail!("quic.sockopts is only supported on Linux");
    }
    if let Some(path) = &cfg.fd_control_unix_socket {
        ensure!(
            !path.is_empty(),
            "quic.sockopts.fdControlUnixSocket is empty"
        );
    }
    Ok(())
}

/// Bind a non-blocking UDP socket and apply the configured options.
pub fn bind_udp(addr: SocketAddr, cfg: &Sockopts) -> io::Result<std::net::UdpSocket> {
    validate(cfg).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let socket = std::net::UdpSocket::bind(addr)?;
    socket.set_nonblocking(true)?;
    apply(&socket, cfg)?;
    Ok(socket)
}

/// Apply options to an already-bound socket.
pub fn apply(socket: &std::net::UdpSocket, cfg: &Sockopts) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        apply_fd(socket.as_raw_fd(), cfg)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, cfg);
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub fn apply_fd(fd: std::os::fd::RawFd, cfg: &Sockopts) -> io::Result<()> {
    if let Some(iface) = &cfg.bind_interface {
        let name = std::ffi::CString::new(iface.as_str())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid bindInterface"))?;
        // SAFETY: fd is a valid socket, name is a valid NUL-terminated string.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                name.as_ptr().cast(),
                name.as_bytes_with_nul().len() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    if let Some(mark) = cfg.fwmark {
        let value = mark as libc::c_int;
        // SAFETY: fd is a valid socket and value points to a c_int.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&value as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    if let Some(path) = &cfg.fd_control_unix_socket {
        send_fd(fd, path)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn send_fd(fd: std::os::fd::RawFd, path: &str) -> io::Result<()> {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(FD_CONTROL_TIMEOUT))?;
    stream.set_write_timeout(Some(FD_CONTROL_TIMEOUT))?;

    // sendmsg with SCM_RIGHTS and no payload, matching upstream.
    let mut cmsg_buf = [0u8; 64];
    // SAFETY: all pointers refer to live locals for the duration of sendmsg.
    let sent = unsafe {
        let mut iov = libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        };
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 0;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) as _;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::other("failed to build control message"));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
        std::ptr::copy_nonoverlapping(
            &fd as *const libc::c_int,
            libc::CMSG_DATA(cmsg) as *mut libc::c_int,
            1,
        );
        libc::sendmsg(stream.as_raw_fd(), &msg, 0)
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut ack = [0u8; 1];
    let n = stream.read(&mut ack)?;
    if n != 1 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "fd control socket closed unexpectedly",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_fields() {
        assert!(validate(&Sockopts::default()).is_ok());
        assert!(
            validate(&Sockopts {
                bind_interface: Some(String::new()),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            validate(&Sockopts {
                fd_control_unix_socket: Some(String::new()),
                ..Default::default()
            })
            .is_err()
        );
        #[cfg(not(target_os = "linux"))]
        assert!(
            validate(&Sockopts {
                fwmark: Some(1),
                ..Default::default()
            })
            .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bind_and_fwmark_roundtrip() {
        let cfg = Sockopts {
            fwmark: Some(0x1234),
            ..Default::default()
        };
        let socket = match bind_udp("127.0.0.1:0".parse().unwrap(), &cfg) {
            Ok(socket) => socket,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                // SO_MARK requires CAP_NET_ADMIN; skip in unprivileged test runs.
                return;
            }
            Err(e) => panic!("bind_udp failed: {e}"),
        };
        let mut mark: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        use std::os::fd::AsRawFd;
        // SAFETY: valid socket and out pointers.
        let rc = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mut mark as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(mark, 0x1234);
    }
}
