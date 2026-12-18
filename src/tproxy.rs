use std::io;
use std::net::SocketAddr;
use tokio::net::TcpStream;

/// Retrieve the original destination address for a Linux netfilter REDIRECT socket
/// using `SO_ORIGINAL_DST` (IPv4) or `IP6T_SO_ORIGINAL_DST` (IPv6).
#[cfg(target_os = "linux")]
pub fn get_original_dst(stream: &TcpStream) -> io::Result<SocketAddr> {
    use std::mem::{size_of, zeroed};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::AsRawFd;

    const SOL_IP: libc::c_int = 0;
    const SO_ORIGINAL_DST: libc::c_int = 80;
    const SOL_IPV6: libc::c_int = 41;
    const IP6T_SO_ORIGINAL_DST: libc::c_int = 80;

    let fd = stream.as_raw_fd();
    let local = stream.local_addr()?;

    match local {
        SocketAddr::V4(_) => {
            let mut addr: libc::sockaddr_in = unsafe { zeroed() };
            let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    SOL_IP,
                    SO_ORIGINAL_DST,
                    &mut addr as *mut _ as *mut libc::c_void,
                    &mut len,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
            let port = u16::from_be(addr.sin_port);
            Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        SocketAddr::V6(_) => {
            let mut addr: libc::sockaddr_in6 = unsafe { zeroed() };
            let mut len = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    SOL_IPV6,
                    IP6T_SO_ORIGINAL_DST,
                    &mut addr as *mut _ as *mut libc::c_void,
                    &mut len,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
            let port = u16::from_be(addr.sin6_port);
            Ok(SocketAddr::V6(SocketAddrV6::new(
                ip,
                port,
                addr.sin6_flowinfo,
                addr.sin6_scope_id,
            )))
        }
    }
}

#[cfg(target_os = "linux")]
pub fn bind_tproxy_udp_listener(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    use std::mem::{size_of, zeroed};
    use std::os::fd::{FromRawFd, IntoRawFd};

    const SOL_IP: libc::c_int = 0;
    const IP_TRANSPARENT: libc::c_int = 19;
    const IP_RECVORIGDSTADDR: libc::c_int = 20;

    let SocketAddr::V4(v4) = addr else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP TPROXY listener currently supports IPv4 only",
        ));
    };

    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let sock = unsafe { std::net::UdpSocket::from_raw_fd(fd) };

    let one: libc::c_int = 1;
    unsafe {
        if libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &one as *const _ as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        if libc::setsockopt(
            fd,
            SOL_IP,
            IP_TRANSPARENT,
            &one as *const _ as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        if libc::setsockopt(
            fd,
            SOL_IP,
            IP_RECVORIGDSTADDR,
            &one as *const _ as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }

        let mut sa: libc::sockaddr_in = zeroed();
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_port = v4.port().to_be();
        sa.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
        if libc::bind(
            fd,
            &sa as *const _ as *const libc::sockaddr,
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }

    let raw = sock.into_raw_fd();
    Ok(unsafe { std::net::UdpSocket::from_raw_fd(raw) })
}

#[cfg(target_os = "linux")]
pub fn recv_tproxy_udp(
    fd: std::os::fd::RawFd,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    use std::mem::{size_of, zeroed};
    use std::net::{Ipv4Addr, SocketAddrV4};

    const SOL_IP: libc::c_int = 0;
    const IP_ORIGDSTADDR: libc::c_int = 20;

    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let mut src_sa: libc::sockaddr_in = unsafe { zeroed() };
    let mut cmsg_buf = [0u8; 64];

    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_name = &mut src_sa as *mut _ as *mut libc::c_void;
    msg.msg_namelen = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_buf.len() as _;

    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }

    let src = SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::from(u32::from_be(src_sa.sin_addr.s_addr)),
        u16::from_be(src_sa.sin_port),
    ));

    let mut orig_dst: Option<SocketAddr> = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == SOL_IP && (*cmsg).cmsg_type == IP_ORIGDSTADDR {
                let dst_sa = std::ptr::read_unaligned(
                    libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in,
                );
                orig_dst = Some(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(u32::from_be(dst_sa.sin_addr.s_addr)),
                    u16::from_be(dst_sa.sin_port),
                )));
                break;
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    let dst = orig_dst.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing IP_ORIGDSTADDR control message on TPROXY UDP packet",
        )
    })?;

    Ok((n as usize, src, dst))
}

#[cfg(target_os = "linux")]
pub fn bind_transparent_reply_socket(src_addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    use std::mem::{size_of, zeroed};
    use std::os::fd::FromRawFd;

    const SOL_IP: libc::c_int = 0;
    const IP_TRANSPARENT: libc::c_int = 19;

    let SocketAddr::V4(v4) = src_addr else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "transparent UDP reply supports IPv4 only",
        ));
    };

    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let sock = unsafe { std::net::UdpSocket::from_raw_fd(fd) };

    let one: libc::c_int = 1;
    unsafe {
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &one as *const _ as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEPORT,
            &one as *const _ as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        );
        if libc::setsockopt(
            fd,
            SOL_IP,
            IP_TRANSPARENT,
            &one as *const _ as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }

        let mut sa: libc::sockaddr_in = zeroed();
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_port = v4.port().to_be();
        sa.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
        if libc::bind(
            fd,
            &sa as *const _ as *const libc::sockaddr,
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }

    Ok(sock)
}

#[cfg(not(target_os = "linux"))]
pub fn get_original_dst(_stream: &TcpStream) -> io::Result<SocketAddr> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "SO_ORIGINAL_DST is only supported on Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn bind_tproxy_udp_listener(_addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "UDP TPROXY is only supported on Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn recv_tproxy_udp(
    _fd: i32,
    _buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "UDP TPROXY is only supported on Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn bind_transparent_reply_socket(_src_addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "UDP TPROXY is only supported on Linux",
    ))
}
