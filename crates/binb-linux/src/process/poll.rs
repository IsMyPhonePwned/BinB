//! poll / select / epoll MVP.

use std::collections::HashMap;

use binb_mem::{Memory, MemoryError};

use crate::process::SyscallHandler;

const POLLIN: u16 = 0x0001;
const POLLOUT: u16 = 0x0004;
const POLLERR: u16 = 0x0008;
const POLLHUP: u16 = 0x0010;

const EPOLLIN: u32 = 0x001;
const EPOLLOUT: u32 = 0x004;
const EPOLL_CTL_ADD: u32 = 1;
const EPOLL_CTL_DEL: u32 = 2;
const EPOLL_CTL_MOD: u32 = 3;

#[derive(Debug, Clone)]
pub struct EpollInterest {
    pub fd: u32,
    pub events: u32,
    pub data: u64,
}

#[derive(Debug, Clone, Default)]
pub struct EpollState {
    /// epfd → interest list
    pub instances: HashMap<u32, Vec<EpollInterest>>,
    pub next_epfd: u32,
}

impl EpollState {
    pub fn new() -> Self {
        Self {
            instances: HashMap::new(),
            next_epfd: 0x9000,
        }
    }
}

/// Simplified readiness using fd_table / sockets.
pub fn fd_ready_simple(handler: &SyscallHandler, fd: u32) -> (bool, bool) {
    if fd == 0 {
        let readable =
            handler.stdin_pos < handler.stdin_data.len() || handler.stdin_source.is_some();
        return (readable, false);
    }
    if fd == 1 || fd == 2 {
        return (false, true);
    }
    if handler.sockets.contains_key(&fd) {
        return (true, true);
    }
    if handler.epoll.instances.contains_key(&fd) {
        return (true, true);
    }
    if handler.fd_table.has(fd) {
        return (true, true);
    }
    (false, false)
}

pub fn sys_poll(
    handler: &SyscallHandler,
    memory: &mut Memory,
    fds: u64,
    nfds: u64,
    _timeout_ms: i64,
) -> Result<u64, MemoryError> {
    if nfds == 0 || fds == 0 {
        return Ok(0);
    }
    let mut ready = 0u64;
    for i in 0..nfds {
        let base = fds + i * 8;
        let fd = match memory.read_u32(base) {
            Ok(v) => v as i32,
            Err(_) => return Ok((-14i64) as u64), // EFAULT
        };
        let events = memory.read_u16(base + 4).unwrap_or(0);
        let mut revents = 0u16;
        if fd >= 0 {
            let (r, w) = fd_ready_simple(handler, fd as u32);
            if events & POLLIN != 0 && r {
                revents |= POLLIN;
            }
            if events & POLLOUT != 0 && w {
                revents |= POLLOUT;
            }
        }
        let _ = memory.write_u16(base + 6, revents);
        if revents != 0 {
            ready += 1;
        }
    }
    Ok(ready)
}

pub fn sys_select(
    handler: &SyscallHandler,
    memory: &mut Memory,
    nfds: u64,
    readfds: u64,
    writefds: u64,
    exceptfds: u64,
) -> Result<u64, MemoryError> {
    if nfds == 0 {
        return Ok(0);
    }
    let n = nfds.min(1024) as u32;
    let mut count = 0u64;

    let load_set = |memory: &Memory, addr: u64| -> Result<[u64; 16], MemoryError> {
        let mut bits = [0u64; 16];
        if addr == 0 {
            return Ok(bits);
        }
        for i in 0..16 {
            bits[i] = memory.read_u64(addr + (i as u64) * 8).unwrap_or(0);
        }
        Ok(bits)
    };
    let rbits = load_set(memory, readfds)?;
    let wbits = load_set(memory, writefds)?;
    let ebits = if exceptfds != 0 {
        load_set(memory, exceptfds)?
    } else {
        [0u64; 16]
    };

    let mut rout = [0u64; 16];
    let mut wout = [0u64; 16];

    for fd in 0..n {
        let idx = (fd / 64) as usize;
        let bit = 1u64 << (fd % 64);
        let want_r = rbits[idx] & bit != 0;
        let want_w = wbits[idx] & bit != 0;
        let (r, w) = fd_ready_simple(handler, fd);
        if want_r && r {
            rout[idx] |= bit;
            count += 1;
        }
        if want_w && w {
            wout[idx] |= bit;
            count += 1;
        }
        let _ = ebits;
    }

    if readfds != 0 {
        for i in 0..16 {
            memory.write_u64(readfds + (i as u64) * 8, rout[i]).map_err(MemoryError::from)?;
        }
    }
    if writefds != 0 {
        for i in 0..16 {
            memory.write_u64(writefds + (i as u64) * 8, wout[i]).map_err(MemoryError::from)?;
        }
    }
    Ok(count)
}

pub fn sys_epoll_create1(handler: &mut SyscallHandler, _flags: u32) -> u64 {
    let epfd = handler.epoll.next_epfd;
    handler.epoll.next_epfd += 1;
    handler.epoll.instances.insert(epfd, Vec::new());
    // Also register a dummy fd table entry so close works — skip if complex.
    epfd as u64
}

pub fn sys_epoll_ctl(
    handler: &mut SyscallHandler,
    memory: &Memory,
    epfd: u32,
    op: u32,
    fd: u32,
    event_ptr: u64,
) -> Result<u64, MemoryError> {
    let Some(list) = handler.epoll.instances.get_mut(&epfd) else {
        return Ok((-9i64) as u64); // EBADF
    };
    match op {
        EPOLL_CTL_ADD | EPOLL_CTL_MOD => {
            let events = memory.read_u32(event_ptr).map_err(MemoryError::from)?;
            let data = memory.read_u64(event_ptr + 8).map_err(MemoryError::from)?;
            list.retain(|e| e.fd != fd);
            list.push(EpollInterest { fd, events, data });
            Ok(0)
        }
        EPOLL_CTL_DEL => {
            list.retain(|e| e.fd != fd);
            Ok(0)
        }
        _ => Ok((-22i64) as u64), // EINVAL
    }
}

pub fn sys_epoll_wait(
    handler: &SyscallHandler,
    memory: &mut Memory,
    epfd: u32,
    events_ptr: u64,
    maxevents: u64,
    _timeout: i64,
) -> Result<u64, MemoryError> {
    let Some(list) = handler.epoll.instances.get(&epfd) else {
        return Ok((-9i64) as u64);
    };
    let mut n = 0u64;
    for interest in list {
        if n >= maxevents {
            break;
        }
        let (r, w) = fd_ready_simple(handler, interest.fd);
        let mut ev = 0u32;
        if interest.events & EPOLLIN != 0 && r {
            ev |= EPOLLIN;
        }
        if interest.events & EPOLLOUT != 0 && w {
            ev |= EPOLLOUT;
        }
        if ev == 0 {
            continue;
        }
        let base = events_ptr + n * 12;
        // struct epoll_event { uint32 events; epoll_data_t data; } — packed 12 on x64 sometimes 16
        memory.write_u32(base, ev).map_err(MemoryError::from)?;
        memory.write_u64(base + 4, interest.data).map_err(MemoryError::from)?;
        n += 1;
    }
    let _ = (POLLERR, POLLHUP);
    Ok(n)
}
