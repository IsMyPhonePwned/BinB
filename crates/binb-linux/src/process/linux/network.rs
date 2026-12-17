use binb_mem::Memory;
use crate::process::SyscallHandler;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, SocketAddrV4, SocketAddrV6, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream, UdpSocket};

const EPERM: i64 = -1;
const EBADF: i64 = -9;
const EINVAL: i64 = -22;
const EAFNOSUPPORT: i64 = -97;
const ENOTCONN: i64 = -107;
const ECONNREFUSED: i64 = -111;

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;

/// A socket in the emulator, matching the lifecycle of BSD sockets.
pub enum NetSocket {
    /// Created by socket(), not yet connected or bound.
    Unbound { domain: u16, sock_type: u64 },
    TcpConnected(TcpStream),
    TcpListening(TcpListener),
    Udp(UdpSocket),
}

fn parse_sockaddr(memory: &Memory, addr: u64, len: u64) -> Option<SocketAddr> {
    if len < 4 { return None; }
    let family = memory.read_u16(addr).ok()?;
    if family == AF_INET && len >= 8 {
        let port_be = memory.read_u16(addr + 2).ok()?;
        let port = u16::from_be(port_be);
        let a = memory.read_u8(addr + 4).ok()?;
        let b = memory.read_u8(addr + 5).ok()?;
        let c = memory.read_u8(addr + 6).ok()?;
        let d = memory.read_u8(addr + 7).ok()?;
        Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), port)))
    } else if family == AF_INET6 && len >= 28 {
        let port_be = memory.read_u16(addr + 2).ok()?;
        let port = u16::from_be(port_be);
        let mut octets = [0u8; 16];
        for i in 0..16 {
            octets[i] = memory.read_u8(addr + 8 + i as u64).ok()?;
        }
        Some(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(octets), port, 0, 0)))
    } else {
        None
    }
}

fn write_sockaddr(memory: &mut Memory, addr: u64, len_ptr: u64, sa: &SocketAddr) -> bool {
    let ok = (|| -> Result<(), ()> {
        match sa {
            SocketAddr::V4(v4) => {
                memory.write_val(addr, AF_INET as u64, 2).map_err(|_| ())?;
                memory.write_val(addr + 2, v4.port().to_be() as u64, 2).map_err(|_| ())?;
                let oct = v4.ip().octets();
                for (i, &b) in oct.iter().enumerate() {
                    memory.write_val(addr + 4 + i as u64, b as u64, 1).map_err(|_| ())?;
                }
                if len_ptr != 0 {
                    memory.write_val(len_ptr, 16u64, 4).map_err(|_| ())?;
                }
            }
            SocketAddr::V6(v6) => {
                memory.write_val(addr, AF_INET6 as u64, 2).map_err(|_| ())?;
                memory.write_val(addr + 2, v6.port().to_be() as u64, 2).map_err(|_| ())?;
                memory.write_val(addr + 4, 0u64, 4).map_err(|_| ())?;
                let oct = v6.ip().octets();
                for (i, &b) in oct.iter().enumerate() {
                    memory.write_val(addr + 8 + i as u64, b as u64, 1).map_err(|_| ())?;
                }
                memory.write_val(addr + 24, 0u64, 4).map_err(|_| ())?;
                if len_ptr != 0 {
                    memory.write_val(len_ptr, 28u64, 4).map_err(|_| ())?;
                }
            }
        }
        Ok(())
    })();
    ok.is_ok()
}

impl SyscallHandler {
    fn alloc_socket_fd(&mut self, sock: NetSocket) -> u32 {
        let fd = self.next_socket_fd;
        self.next_socket_fd += 1;
        self.sockets.insert(fd, sock);
        fd
    }

    /// socket(domain, type, protocol) → fd or -errno
    pub fn sys_socket(&mut self, domain: u64, sock_type: u64, _protocol: u64) -> u64 {
        if !self.allow_network {
            log::warn!("socket: network not authorized (use --allow-network)");
            return EPERM as u64;
        }
        let family = domain as u16;
        if family != AF_INET && family != AF_INET6 {
            return EAFNOSUPPORT as u64;
        }
        let typ = sock_type & 0xFF;
        if typ != SOCK_STREAM && typ != SOCK_DGRAM {
            return EINVAL as u64;
        }
        if typ == SOCK_DGRAM {
            let bind_addr: SocketAddr = if family == AF_INET6 {
                "[::]:0".parse().unwrap()
            } else {
                "0.0.0.0:0".parse().unwrap()
            };
            match UdpSocket::bind(bind_addr) {
                Ok(s) => {
                    let _ = s.set_nonblocking(false);
                    let fd = self.alloc_socket_fd(NetSocket::Udp(s));
                    log::debug!("socket(UDP) → fd {}", fd);
                    fd as u64
                }
                Err(e) => {
                    log::warn!("socket(UDP): bind failed: {}", e);
                    EPERM as u64
                }
            }
        } else {
            let fd = self.alloc_socket_fd(NetSocket::Unbound { domain: family, sock_type: typ });
            log::debug!("socket(TCP, unbound) → fd {}", fd);
            fd as u64
        }
    }

    /// connect(fd, addr, addrlen) → 0 or -errno
    pub fn sys_connect(&mut self, memory: &Memory, fd: u64, addr_ptr: u64, addr_len: u64) -> u64 {
        if !self.allow_network { return EPERM as u64; }
        let fd32 = fd as u32;
        let target = match parse_sockaddr(memory, addr_ptr, addr_len) {
            Some(a) => a,
            None => return EINVAL as u64,
        };
        let sock = match self.sockets.remove(&fd32) {
            Some(s) => s,
            None => return EBADF as u64,
        };
        match sock {
            NetSocket::Unbound { .. } => {
                log::info!("connect fd {} → {}", fd32, target);
                match TcpStream::connect(target) {
                    Ok(stream) => {
                        let _ = stream.set_nonblocking(false);
                        self.sockets.insert(fd32, NetSocket::TcpConnected(stream));
                        0
                    }
                    Err(e) => {
                        log::warn!("connect: {}", e);
                        self.sockets.insert(fd32, NetSocket::Unbound { domain: AF_INET, sock_type: SOCK_STREAM });
                        ECONNREFUSED as u64
                    }
                }
            }
            NetSocket::Udp(ref _s) => {
                self.sockets.insert(fd32, sock);
                0
            }
            other => {
                self.sockets.insert(fd32, other);
                EINVAL as u64
            }
        }
    }

    /// bind(fd, addr, addrlen) → 0 or -errno
    pub fn sys_bind(&mut self, memory: &Memory, fd: u64, addr_ptr: u64, addr_len: u64) -> u64 {
        if !self.allow_network { return EPERM as u64; }
        let fd32 = fd as u32;
        let bind_addr = match parse_sockaddr(memory, addr_ptr, addr_len) {
            Some(a) => a,
            None => return EINVAL as u64,
        };
        let sock = match self.sockets.remove(&fd32) {
            Some(s) => s,
            None => return EBADF as u64,
        };
        match sock {
            NetSocket::Unbound { .. } => {
                log::info!("bind fd {} → {}", fd32, bind_addr);
                match TcpListener::bind(bind_addr) {
                    Ok(listener) => {
                        let _ = listener.set_nonblocking(false);
                        self.sockets.insert(fd32, NetSocket::TcpListening(listener));
                        0
                    }
                    Err(e) => {
                        log::warn!("bind: {}", e);
                        self.sockets.insert(fd32, NetSocket::Unbound { domain: AF_INET, sock_type: SOCK_STREAM });
                        EPERM as u64
                    }
                }
            }
            NetSocket::Udp(_) => {
                self.sockets.insert(fd32, sock);
                0
            }
            other => {
                self.sockets.insert(fd32, other);
                EINVAL as u64
            }
        }
    }

    /// listen(fd, backlog) → 0 or -errno
    pub fn sys_listen(&mut self, fd: u64, _backlog: u64) -> u64 {
        if !self.allow_network { return EPERM as u64; }
        let fd32 = fd as u32;
        match self.sockets.get(&fd32) {
            Some(NetSocket::TcpListening(_)) => 0,
            Some(_) => EINVAL as u64,
            None => EBADF as u64,
        }
    }

    /// accept(fd, addr, addrlen) → new_fd or -errno
    pub fn sys_accept(&mut self, memory: &mut Memory, fd: u64, addr_ptr: u64, len_ptr: u64) -> u64 {
        if !self.allow_network { return EPERM as u64; }
        let fd32 = fd as u32;
        let listener = match self.sockets.get(&fd32) {
            Some(NetSocket::TcpListening(_)) => {}
            Some(_) => return EINVAL as u64,
            None => return EBADF as u64,
        };
        let _ = listener;
        let (stream, peer) = {
            let listener = match self.sockets.get(&fd32) {
                Some(NetSocket::TcpListening(l)) => l,
                _ => return EBADF as u64,
            };
            match listener.accept() {
                Ok((s, a)) => (s, a),
                Err(e) => {
                    log::warn!("accept: {}", e);
                    return ECONNREFUSED as u64;
                }
            }
        };
        if addr_ptr != 0 {
            write_sockaddr(memory, addr_ptr, len_ptr, &peer);
        }
        let _ = stream.set_nonblocking(false);
        let new_fd = self.alloc_socket_fd(NetSocket::TcpConnected(stream));
        log::info!("accept fd {} → new fd {} from {}", fd32, new_fd, peer);
        new_fd as u64
    }

    /// sendto(fd, buf, len, flags, dest_addr, addrlen) → bytes_sent or -errno
    pub fn sys_sendto(&mut self, memory: &Memory, fd: u64, buf: u64, len: u64, _flags: u64, _dest_addr: u64, _addrlen: u64) -> u64 {
        if !self.allow_network { return EPERM as u64; }
        let fd32 = fd as u32;
        let count = len as usize;
        let mut data = vec![0u8; count];
        for i in 0..count {
            match memory.read_u8(buf + i as u64) {
                Ok(b) => data[i] = b,
                Err(_) => return EINVAL as u64,
            }
        }
        match self.sockets.get_mut(&fd32) {
            Some(NetSocket::TcpConnected(stream)) => {
                match stream.write(&data) {
                    Ok(n) => n as u64,
                    Err(e) => {
                        log::warn!("send fd {}: {}", fd32, e);
                        EPERM as u64
                    }
                }
            }
            Some(NetSocket::Udp(udp)) => {
                match udp.send(&data) {
                    Ok(n) => n as u64,
                    Err(e) => {
                        log::warn!("send fd {}: {}", fd32, e);
                        EPERM as u64
                    }
                }
            }
            Some(_) => ENOTCONN as u64,
            None => EBADF as u64,
        }
    }

    /// recvfrom(fd, buf, len, flags, src_addr, addrlen) → bytes_recv or -errno
    pub fn sys_recvfrom(&mut self, memory: &mut Memory, fd: u64, buf: u64, len: u64, _flags: u64, src_addr: u64, addrlen_ptr: u64) -> u64 {
        if !self.allow_network { return EPERM as u64; }
        let fd32 = fd as u32;
        let count = len as usize;
        let mut data = vec![0u8; count];
        match self.sockets.get_mut(&fd32) {
            Some(NetSocket::TcpConnected(stream)) => {
                match stream.read(&mut data) {
                    Ok(n) => {
                        for i in 0..n {
                            let _ = memory.write_val(buf + i as u64, data[i] as u64, 1);
                        }
                        n as u64
                    }
                    Err(e) => {
                        log::warn!("recv fd {}: {}", fd32, e);
                        ECONNREFUSED as u64
                    }
                }
            }
            Some(NetSocket::Udp(udp)) => {
                match udp.recv_from(&mut data) {
                    Ok((n, peer)) => {
                        for i in 0..n {
                            let _ = memory.write_val(buf + i as u64, data[i] as u64, 1);
                        }
                        if src_addr != 0 {
                            write_sockaddr(memory, src_addr, addrlen_ptr, &peer);
                        }
                        n as u64
                    }
                    Err(e) => {
                        log::warn!("recvfrom fd {}: {}", fd32, e);
                        ECONNREFUSED as u64
                    }
                }
            }
            Some(_) => ENOTCONN as u64,
            None => EBADF as u64,
        }
    }

    /// shutdown(fd, how) → 0 or -errno
    pub fn sys_shutdown(&mut self, fd: u64, how: u64) -> u64 {
        let fd32 = fd as u32;
        let shut = match how {
            0 => Shutdown::Read,
            1 => Shutdown::Write,
            _ => Shutdown::Both,
        };
        match self.sockets.get(&fd32) {
            Some(NetSocket::TcpConnected(stream)) => {
                let _ = stream.shutdown(shut);
                0
            }
            Some(_) => 0,
            None => EBADF as u64,
        }
    }

    /// getsockname(fd, addr, addrlen) → 0 or -errno
    pub fn sys_getsockname(&mut self, memory: &mut Memory, fd: u64, addr_ptr: u64, len_ptr: u64) -> u64 {
        let fd32 = fd as u32;
        let local = match self.sockets.get(&fd32) {
            Some(NetSocket::TcpConnected(s)) => s.local_addr().ok(),
            Some(NetSocket::TcpListening(l)) => l.local_addr().ok(),
            Some(NetSocket::Udp(u)) => u.local_addr().ok(),
            Some(NetSocket::Unbound { .. }) => Some("0.0.0.0:0".parse().unwrap()),
            None => return EBADF as u64,
        };
        if let Some(sa) = local {
            write_sockaddr(memory, addr_ptr, len_ptr, &sa);
        }
        0
    }

    /// getpeername(fd, addr, addrlen) → 0 or -errno
    pub fn sys_getpeername(&mut self, memory: &mut Memory, fd: u64, addr_ptr: u64, len_ptr: u64) -> u64 {
        let fd32 = fd as u32;
        let peer = match self.sockets.get(&fd32) {
            Some(NetSocket::TcpConnected(s)) => s.peer_addr().ok(),
            Some(_) => return ENOTCONN as u64,
            None => return EBADF as u64,
        };
        if let Some(sa) = peer {
            write_sockaddr(memory, addr_ptr, len_ptr, &sa);
        }
        0
    }

    /// setsockopt(fd, level, optname, optval, optlen) → 0 (stub: always succeed)
    pub fn sys_setsockopt(&self, fd: u64) -> u64 {
        let fd32 = fd as u32;
        if self.sockets.contains_key(&fd32) { 0 } else { EBADF as u64 }
    }

    /// getsockopt(fd, level, optname, optval, optlen) → 0 (stub: zero-fill)
    pub fn sys_getsockopt(&self, memory: &mut Memory, fd: u64, _level: u64, _optname: u64, optval: u64, optlen_ptr: u64) -> u64 {
        let fd32 = fd as u32;
        if !self.sockets.contains_key(&fd32) { return EBADF as u64; }
        if optval != 0 && optlen_ptr != 0 {
            let len = memory.read_u32(optlen_ptr).unwrap_or(0) as usize;
            for i in 0..len.min(128) {
                let _ = memory.write_val(optval + i as u64, 0u64, 1);
            }
        }
        0
    }

    /// close a socket fd (called from sys_close if fd is in sockets map)
    pub fn close_socket(&mut self, fd: u32) -> bool {
        if let Some(sock) = self.sockets.remove(&fd) {
            match sock {
                NetSocket::TcpConnected(s) => { let _ = s.shutdown(Shutdown::Both); }
                NetSocket::TcpListening(_) => {}
                NetSocket::Udp(_) => {}
                NetSocket::Unbound { .. } => {}
            }
            true
        } else {
            false
        }
    }

    /// sendmsg / recvmsg stubs
    pub fn sys_sendmsg(&mut self, memory: &Memory, fd: u64, _msg_ptr: u64, _flags: u64) -> u64 {
        self.sys_sendto(memory, fd, 0, 0, 0, 0, 0)
    }

    pub fn sys_recvmsg(&mut self, _memory: &mut Memory, _fd: u64, _msg_ptr: u64, _flags: u64) -> u64 {
        ENOTCONN as u64
    }
}

#[cfg(test)]
mod tests {
    use crate::process::linux::test_support::{setup_64, DATA_BASE, set_args_64};
    use crate::process::SyscallAction;
    use binb_x86::cpu::reg;

    #[test]
    fn socket_requires_allow_network() {
        let (mut cpu, mut mem, mut handler) = setup_64();
        set_args_64(&mut cpu, 41, 2, 1, 0, 0, 0, 0);
        handler.handle(&mut cpu, &mut mem).unwrap();
        assert_eq!(cpu.gpr[reg::RAX] as i64, -1);
    }

    #[test]
    fn socket_when_allowed() {
        let (mut cpu, mut mem, mut handler) = setup_64();
        handler.allow_network = true;
        set_args_64(&mut cpu, 41, 2, 1, 0, 0, 0, 0);
        handler.handle(&mut cpu, &mut mem).unwrap();
        assert!(cpu.gpr[reg::RAX] as i64 >= 0);
        let fd = cpu.gpr[reg::RAX];
        set_args_64(&mut cpu, 54, fd, 0, 0, 0, 0, 0);
        assert!(matches!(
            handler.handle(&mut cpu, &mut mem).unwrap(),
            SyscallAction::Continue
        ));
        set_args_64(&mut cpu, 48, fd, 0, 0, 0, 0, 0);
        handler.handle(&mut cpu, &mut mem).unwrap();
    }

    #[test]
    fn network_calls_on_bad_fd() {
        let (mut cpu, mut mem, mut handler) = setup_64();
        for nr in [42u64, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 54, 55, 288] {
            set_args_64(&mut cpu, nr, 0x8000, DATA_BASE, 16, 0, 0, 0);
            handler.handle(&mut cpu, &mut mem).unwrap();
        }
        set_args_64(&mut cpu, 53, 0, 0, 0, 0, 0, 0);
        handler.handle(&mut cpu, &mut mem).unwrap();
        assert_eq!(cpu.gpr[reg::RAX] as i64, -93);
    }
}
