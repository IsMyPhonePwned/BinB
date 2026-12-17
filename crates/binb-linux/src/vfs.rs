//! Virtual filesystem and file-descriptor table.
//!
//! On native builds the VFS is backed by a **sysroot** directory on the host
//! filesystem (e.g. an extracted Debian/Ubuntu root).  On WASM builds (or when
//! no sysroot is configured) files can be pre-loaded into an in-memory map.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use serde_json;

// ═══════════════════════════════════════════════════════════════════════════
//  Virtual Filesystem
// ═══════════════════════════════════════════════════════════════════════════

/// A virtual filesystem that resolves guest paths to real file contents.
#[derive(Clone)]
pub struct VirtualFs {
    /// Host path to the sysroot directory (native only).
    sysroot: Option<String>,
    /// In-memory file store: guest absolute path → contents.
    files: HashMap<String, Vec<u8>>,
    /// Paths that were created or written by the emulated program (O_CREAT or close sync).
    modified_paths: HashSet<String>,
    /// Guest paths successfully resolved via [`Self::read_file`] / [`Self::exists`].
    /// `RefCell` so recording works through shared `&VirtualFs` (loader / syscalls).
    accessed_paths: RefCell<HashSet<String>>,
}

impl VirtualFs {
    pub fn new() -> Self {
        Self {
            sysroot: None,
            files: HashMap::new(),
            modified_paths: HashSet::new(),
            accessed_paths: RefCell::new(HashSet::new()),
        }
    }

    pub fn with_sysroot(path: &str) -> Self {
        Self {
            sysroot: Some(path.to_string()),
            files: HashMap::new(),
            modified_paths: HashSet::new(),
            accessed_paths: RefCell::new(HashSet::new()),
        }
    }

    /// Host directory mounted as guest `/`, if any.
    pub fn sysroot_path(&self) -> Option<&str> {
        self.sysroot.as_deref()
    }

    /// Pre-load a file into the in-memory store.
    pub fn add_file(&mut self, guest_path: &str, data: Vec<u8>) {
        let norm = normalise(guest_path);
        log::debug!("vfs: add_file '{}' ({} bytes)", norm, data.len());
        self.files.insert(norm, data);
    }

    /// Mark a path as modified during emulation (created via O_CREAT or written and synced on close).
    pub fn mark_modified(&mut self, guest_path: &str) {
        let norm = normalise(guest_path);
        self.modified_paths.insert(norm);
    }

    /// True if this path was modified during the current run (vs original from sysroot/upload).
    pub fn is_modified(&self, guest_path: &str) -> bool {
        self.modified_paths.contains(&normalise(guest_path))
    }

    /// List all in-memory files (guest path and size). Used by the UI to show VFS contents.
    /// Sorted by path so the list is deterministic and UI display is consistent.
    pub fn list_in_memory_files(&self) -> Vec<(String, u64)> {
        let mut list: Vec<_> = self
            .files
            .iter()
            .map(|(path, data)| (path.clone(), data.len() as u64))
            .collect();
        list.sort_by(|a, b| a.0.cmp(&b.0));
        list
    }

    /// Guest paths the emulator has successfully resolved (sorted).
    pub fn list_accessed_paths(&self) -> Vec<String> {
        let mut list: Vec<_> = self.accessed_paths.borrow().iter().cloned().collect();
        list.sort();
        list
    }

    fn note_access(&self, path: &str) {
        self.accessed_paths.borrow_mut().insert(path.to_string());
    }

    /// Listing of the host sysroot as guest paths (capped), for UIs.
    ///
    /// Returns `(guest_path, size_or_0, is_dir)`. Only available on native builds
    /// with a configured sysroot; otherwise empty. Sorted by guest path.
    pub fn list_sysroot_entries(&self, max: usize) -> Vec<(String, u64, bool)> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            use std::collections::VecDeque;

            let Some(root) = &self.sysroot else {
                return Vec::new();
            };
            if max == 0 {
                return Vec::new();
            }
            let root_path = std::path::Path::new(root);
            if !root_path.is_dir() {
                return Vec::new();
            }
            let mut out = Vec::new();
            let mut q = VecDeque::from([root_path.to_path_buf()]);
            while let Some(dir) = q.pop_front() {
                let Ok(rd) = std::fs::read_dir(&dir) else {
                    continue;
                };
                let mut kids: Vec<_> = rd.filter_map(|e| e.ok()).collect();
                kids.sort_by_key(|e| e.file_name());
                for ent in kids {
                    let path = ent.path();
                    let Ok(rel) = path.strip_prefix(root_path) else {
                        continue;
                    };
                    let guest = format!("/{}", rel.to_string_lossy().replace('\\', "/"));
                    let is_dir = path.is_dir();
                    let size = if is_dir {
                        0
                    } else {
                        ent.metadata().map(|m| m.len()).unwrap_or(0)
                    };
                    out.push((guest, size, is_dir));
                    if is_dir {
                        q.push_back(path);
                    }
                    if out.len() >= max {
                        out.sort_by(|a, b| a.0.cmp(&b.0));
                        return out;
                    }
                }
            }
            out.sort_by(|a, b| a.0.cmp(&b.0));
            out
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = max;
            Vec::new()
        }
    }

    /// Read the entire contents of a guest path.
    pub fn read_file(&self, guest_path: &str) -> Option<Vec<u8>> {
        let norm = normalise(guest_path);

        // 1. Check in-memory store (exact key)
        if let Some(data) = self.files.get(&norm) {
            log::debug!("vfs: read_file '{}' -> in-memory ({} bytes)", norm, data.len());
            self.note_access(&norm);
            return Some(data.clone());
        }

        // 1b. Case-insensitive match for in-memory store (ZIPs may have e.g. MSVCRT.DLL)
        let norm_lower = norm.to_lowercase();
        if let Some((key, data)) = self.files.iter().find(|(k, _)| k.to_lowercase() == norm_lower) {
            log::debug!(
                "vfs: read_file '{}' -> in-memory ({} bytes, matched '{}')",
                norm,
                data.len(),
                key
            );
            self.note_access(key);
            return Some(data.clone());
        }

        // 2. Try the sysroot on native builds
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(root) = &self.sysroot {
            let real = format!("{}/{}", root.trim_end_matches('/'), norm);
            if let Ok(data) = std::fs::read(&real) {
                log::debug!("vfs: read {} -> host {}", norm, real);
                self.note_access(&norm);
                return Some(data);
            }
            let real2 = format!(
                "{}/{}",
                root.trim_end_matches('/'),
                norm.trim_start_matches('/')
            );
            if real2 != real {
                if let Ok(data) = std::fs::read(&real2) {
                    log::debug!("vfs: read {} -> host {}", norm, real2);
                    self.note_access(&norm);
                    return Some(data);
                }
            }
        }

        None
    }

    /// Check whether a guest path exists.
    pub fn exists(&self, guest_path: &str) -> bool {
        let norm = normalise(guest_path);

        if self.files.contains_key(&norm) {
            self.note_access(&norm);
            return true;
        }
        let norm_lower = norm.to_lowercase();
        if let Some(key) = self.files.keys().find(|k| k.to_lowercase() == norm_lower) {
            self.note_access(key);
            return true;
        }

        #[cfg(not(target_arch = "wasm32"))]
        if let Some(root) = &self.sysroot {
            let real = format!("{}/{}", root.trim_end_matches('/'), norm);
            if std::path::Path::new(&real).exists() {
                self.note_access(&norm);
                return true;
            }
        }

        false
    }

    /// Check whether a guest path is a directory.
    pub fn is_dir(&self, guest_path: &str) -> bool {
        let norm = normalise(guest_path);

        // In-memory files don't have directory info — check sysroot only
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(root) = &self.sysroot {
            let real = format!("{}/{}", root.trim_end_matches('/'), norm);
            if std::path::Path::new(&real).is_dir() {
                return true;
            }
        }

        // Heuristic: if any in-memory file starts with norm + "/", it's a dir
        let prefix = if norm.ends_with('/') {
            norm.clone()
        } else {
            format!("{}/", norm)
        };
        self.files.keys().any(|k| k.starts_with(&prefix))
    }

    /// Read a symlink target from the sysroot.
    pub fn read_link(&self, guest_path: &str) -> Option<String> {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(root) = &self.sysroot {
            let norm = normalise(guest_path);
            let real = format!("{}/{}", root.trim_end_matches('/'), norm);
            if let Ok(target) = std::fs::read_link(&real) {
                return Some(target.to_string_lossy().into_owned());
            }
        }
        let _ = guest_path;
        None
    }

    /// Get the size of a file, if it exists.
    pub fn file_size(&self, guest_path: &str) -> Option<u64> {
        let norm = normalise(guest_path);

        if let Some(data) = self.files.get(&norm) {
            return Some(data.len() as u64);
        }

        #[cfg(not(target_arch = "wasm32"))]
        if let Some(root) = &self.sysroot {
            let real = format!("{}/{}", root.trim_end_matches('/'), norm);
            if let Ok(meta) = std::fs::metadata(&real) {
                return Some(meta.len());
            }
        }

        None
    }

    pub fn has_sysroot(&self) -> bool {
        self.sysroot.is_some()
    }
}

impl Default for VirtualFs {
    fn default() -> Self {
        Self::new()
    }
}

fn normalise(path: &str) -> String {
    if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{}", path)
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  File-Descriptor Table
// ═══════════════════════════════════════════════════════════════════════════

/// Flags stored on each file descriptor.
#[derive(Clone, Copy)]
pub struct FdFlags {
    /// O_CLOEXEC (FD_CLOEXEC)
    pub cloexec: bool,
    /// O_NONBLOCK
    pub nonblock: bool,
    /// Open mode flags (O_RDONLY=0, O_WRONLY=1, O_RDWR=2)
    pub open_flags: u32,
}

impl Default for FdFlags {
    fn default() -> Self {
        Self {
            cloexec: false,
            nonblock: false,
            open_flags: 0,
        }
    }
}

/// An open file descriptor.
#[derive(Clone)]
pub struct FdEntry {
    pub path: String,
    pub data: Vec<u8>,
    pub pos: usize,
    pub fd_flags: FdFlags,
    /// Is this the read end of a pipe?
    pub pipe_read: bool,
    /// Is this the write end of a pipe?
    pub pipe_write: bool,
    /// Shared pipe buffer id (for linking pipe read/write ends).
    pub pipe_id: Option<u32>,
}

/// Simple file-descriptor table.  FDs 0/1/2 are handled specially by the
/// syscall layer (stdin/stdout/stderr) and are *not* stored here.
#[derive(Clone)]
pub struct FdTable {
    entries: HashMap<u32, FdEntry>,
    next_fd: u32,
    next_pipe_id: u32,
    /// Pipe buffers: pipe_id -> accumulated data
    pipe_buffers: HashMap<u32, Vec<u8>>,
}

impl FdTable {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            next_fd: 3,
            next_pipe_id: 1,
            pipe_buffers: HashMap::new(),
        }
    }

    fn alloc_fd(&mut self) -> u32 {
        let fd = self.next_fd;
        self.next_fd += 1;
        fd
    }

    fn alloc_fd_at_least(&mut self, min: u32) -> u32 {
        let fd = if min >= self.next_fd {
            min
        } else {
            // Find the lowest fd >= min that's not in use
            let mut fd = min;
            while self.entries.contains_key(&fd) {
                fd += 1;
            }
            fd
        };
        if fd >= self.next_fd {
            self.next_fd = fd + 1;
        }
        fd
    }

    /// Check if a fd exists in the table.
    pub fn has(&self, fd: u32) -> bool {
        self.entries.contains_key(&fd)
    }

    /// Get the path associated with a fd (if any).
    pub fn get_path(&self, fd: u32) -> Option<String> {
        self.entries.get(&fd).map(|e| e.path.clone())
    }

    /// Return the path for a file descriptor.
    pub fn path(&self, fd: u32) -> Option<&str> {
        self.entries.get(&fd).map(|e| e.path.as_str())
    }

    /// Return a clone of the full file data for a file descriptor.
    pub fn read_all(&self, fd: u32) -> Option<Vec<u8>> {
        self.entries.get(&fd).map(|e| e.data.clone())
    }

    /// Add a stdio fd entry (for dup operations on stdin/stdout/stderr).
    pub fn add_stdio(&mut self, fd: u32, path: &str) {
        log::debug!("fd_table: adding stdio fd={} ({})", fd, path);
        self.entries.insert(
            fd,
            FdEntry {
                path: path.to_string(),
                data: Vec::new(),
                pos: 0,
                fd_flags: FdFlags {
                    cloexec: false,
                    nonblock: false,
                    open_flags: 0,
                },
                pipe_read: false,
                pipe_write: false,
                pipe_id: None,
            },
        );
    }

    /// Open a file, returning its fd number.
    pub fn open(&mut self, path: String, data: Vec<u8>, flags: u32) -> u32 {
        let fd = self.alloc_fd();
        let cloexec = flags & 0o2000000 != 0; // O_CLOEXEC
        let nonblock = flags & 0o4000 != 0; // O_NONBLOCK
        log::debug!("fd_table: open '{}' -> fd={} (flags={:#o}, {} bytes)", path, fd, flags, data.len());
        self.entries.insert(
            fd,
            FdEntry {
                path,
                data,
                pos: 0,
                fd_flags: FdFlags {
                    cloexec,
                    nonblock,
                    open_flags: flags,
                },
                pipe_read: false,
                pipe_write: false,
                pipe_id: None,
            },
        );
        fd
    }

    /// Close an fd.  Returns `true` if it existed.
    pub fn close(&mut self, fd: u32) -> bool {
        if let Some(entry) = self.take_entry(fd) {
            if let Some(pid) = entry.pipe_id {
                self.drop_pipe_if_unused(pid);
            }
            true
        } else {
            false
        }
    }

    /// Remove an fd and return its entry (for close path that may sync to VFS).
    pub fn take_entry(&mut self, fd: u32) -> Option<FdEntry> {
        let entry = self.entries.remove(&fd)?;
        log::debug!("fd_table: take_entry fd={} (path='{}')", fd, entry.path);
        Some(entry)
    }

    /// If no remaining fd uses this pipe id, remove its buffer.
    pub fn drop_pipe_if_unused(&mut self, pid: u32) {
        let has_other = self.entries.values().any(|e| e.pipe_id == Some(pid));
        if !has_other {
            self.pipe_buffers.remove(&pid);
        }
    }

    /// Duplicate an fd, returning a new fd number.
    pub fn dup(&mut self, old_fd: u32) -> Option<u32> {
        let entry = self.entries.get(&old_fd)?;
        let new_entry = FdEntry {
            path: entry.path.clone(),
            data: entry.data.clone(),
            pos: entry.pos,
            fd_flags: FdFlags {
                cloexec: false, // dup() clears FD_CLOEXEC
                ..entry.fd_flags
            },
            pipe_read: entry.pipe_read,
            pipe_write: entry.pipe_write,
            pipe_id: entry.pipe_id,
        };
        let new_fd = self.alloc_fd();
        self.entries.insert(new_fd, new_entry);
        Some(new_fd)
    }

    /// Duplicate old_fd to exactly new_fd (dup2 semantics).
    pub fn dup2(&mut self, old_fd: u32, new_fd: u32) -> Option<u32> {
        if old_fd == new_fd {
            // If old_fd is valid, return new_fd; otherwise error
            if self.entries.contains_key(&old_fd) {
                return Some(new_fd);
            }
            return None;
        }
        let entry = self.entries.get(&old_fd)?;
        let new_entry = FdEntry {
            path: entry.path.clone(),
            data: entry.data.clone(),
            pos: entry.pos,
            fd_flags: FdFlags {
                cloexec: false,
                ..entry.fd_flags
            },
            pipe_read: entry.pipe_read,
            pipe_write: entry.pipe_write,
            pipe_id: entry.pipe_id,
        };
        // Close new_fd if it was open
        self.close(new_fd);
        self.entries.insert(new_fd, new_entry);
        if new_fd >= self.next_fd {
            self.next_fd = new_fd + 1;
        }
        Some(new_fd)
    }

    /// dup3: like dup2 but old_fd != new_fd required, and supports O_CLOEXEC.
    pub fn dup3(&mut self, old_fd: u32, new_fd: u32, flags: u32) -> Option<u32> {
        if old_fd == new_fd {
            return None; // EINVAL
        }
        let entry = self.entries.get(&old_fd)?;
        let cloexec = flags & 0o2000000 != 0;
        let new_entry = FdEntry {
            path: entry.path.clone(),
            data: entry.data.clone(),
            pos: entry.pos,
            fd_flags: FdFlags {
                cloexec,
                ..entry.fd_flags
            },
            pipe_read: entry.pipe_read,
            pipe_write: entry.pipe_write,
            pipe_id: entry.pipe_id,
        };
        self.close(new_fd);
        self.entries.insert(new_fd, new_entry);
        if new_fd >= self.next_fd {
            self.next_fd = new_fd + 1;
        }
        Some(new_fd)
    }

    /// Create a pipe pair: returns (read_fd, write_fd).
    pub fn pipe(&mut self, flags: u32) -> (u32, u32) {
        log::debug!("fd_table: creating pipe (flags={:#o})", flags);
        let pid = self.next_pipe_id;
        self.next_pipe_id += 1;
        self.pipe_buffers.insert(pid, Vec::new());

        let cloexec = flags & 0o2000000 != 0;
        let nonblock = flags & 0o4000 != 0;

        let read_fd = self.alloc_fd();
        self.entries.insert(
            read_fd,
            FdEntry {
                path: format!("pipe:[{}]", pid),
                data: Vec::new(),
                pos: 0,
                fd_flags: FdFlags {
                    cloexec,
                    nonblock,
                    open_flags: 0, // O_RDONLY
                },
                pipe_read: true,
                pipe_write: false,
                pipe_id: Some(pid),
            },
        );

        let write_fd = self.alloc_fd();
        self.entries.insert(
            write_fd,
            FdEntry {
                path: format!("pipe:[{}]", pid),
                data: Vec::new(),
                pos: 0,
                fd_flags: FdFlags {
                    cloexec,
                    nonblock,
                    open_flags: 1, // O_WRONLY
                },
                pipe_read: false,
                pipe_write: true,
                pipe_id: Some(pid),
            },
        );

        (read_fd, write_fd)
    }

    /// Write data to a pipe's write end.
    pub fn pipe_write(&mut self, fd: u32, data: &[u8]) -> Option<usize> {
        let pid = {
            let entry = self.entries.get(&fd)?;
            if !entry.pipe_write {
                return None;
            }
            entry.pipe_id?
        };
        let buf = self.pipe_buffers.get_mut(&pid)?;
        buf.extend_from_slice(data);
        Some(data.len())
    }

    /// Read data from a pipe's read end.
    pub fn pipe_read(&mut self, fd: u32, count: usize) -> Option<Vec<u8>> {
        let pid = {
            let entry = self.entries.get(&fd)?;
            if !entry.pipe_read {
                return None;
            }
            entry.pipe_id?
        };
        let buf = self.pipe_buffers.get_mut(&pid)?;
        let n = count.min(buf.len());
        let data = buf[..n].to_vec();
        buf.drain(..n);
        Some(data)
    }

    /// F_DUPFD: dup to the lowest fd >= arg.
    pub fn dupfd(&mut self, old_fd: u32, min_fd: u32, cloexec: bool) -> Option<u32> {
        let entry = self.entries.get(&old_fd)?;
        let new_entry = FdEntry {
            path: entry.path.clone(),
            data: entry.data.clone(),
            pos: entry.pos,
            fd_flags: FdFlags {
                cloexec,
                ..entry.fd_flags
            },
            pipe_read: entry.pipe_read,
            pipe_write: entry.pipe_write,
            pipe_id: entry.pipe_id,
        };
        let new_fd = self.alloc_fd_at_least(min_fd);
        self.entries.insert(new_fd, new_entry);
        Some(new_fd)
    }

    /// Get FD flags (for fcntl F_GETFD).
    pub fn get_fd_flags(&self, fd: u32) -> Option<u32> {
        let entry = self.entries.get(&fd)?;
        let mut flags = 0u32;
        if entry.fd_flags.cloexec {
            flags |= 1; // FD_CLOEXEC
        }
        Some(flags)
    }

    /// Set FD flags (for fcntl F_SETFD).
    pub fn set_fd_flags(&mut self, fd: u32, flags: u32) -> bool {
        if let Some(entry) = self.entries.get_mut(&fd) {
            entry.fd_flags.cloexec = flags & 1 != 0;
            true
        } else {
            false
        }
    }

    /// Get file status flags (for fcntl F_GETFL).
    pub fn get_fl_flags(&self, fd: u32) -> Option<u32> {
        let entry = self.entries.get(&fd)?;
        let mut flags = entry.fd_flags.open_flags & 0o3; // O_RDONLY/O_WRONLY/O_RDWR
        if entry.fd_flags.nonblock {
            flags |= 0o4000;
        }
        Some(flags)
    }

    /// Set file status flags (for fcntl F_SETFL).
    pub fn set_fl_flags(&mut self, fd: u32, flags: u32) -> bool {
        if let Some(entry) = self.entries.get_mut(&fd) {
            entry.fd_flags.nonblock = flags & 0o4000 != 0;
            true
        } else {
            false
        }
    }

    pub fn get(&self, fd: u32) -> Option<&FdEntry> {
        self.entries.get(&fd)
    }

    pub fn get_mut(&mut self, fd: u32) -> Option<&mut FdEntry> {
        self.entries.get_mut(&fd)
    }

    pub fn contains(&self, fd: u32) -> bool {
        self.entries.contains_key(&fd)
    }

    /// Open fds sorted by number (for UIs / debugging).
    pub fn list(&self) -> Vec<(u32, &FdEntry)> {
        let mut list: Vec<_> = self.entries.iter().map(|(fd, e)| (*fd, e)).collect();
        list.sort_by_key(|(fd, _)| *fd);
        list
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Read up to `count` bytes from `fd`, advancing the position.
    pub fn read(&mut self, fd: u32, count: usize) -> Option<Vec<u8>> {
        // Check if it's a pipe read
        {
            let entry = self.entries.get(&fd)?;
            if entry.pipe_read {
                return self.pipe_read(fd, count);
            }
        }
        let entry = self.entries.get_mut(&fd)?;
        let avail = entry.data.len().saturating_sub(entry.pos);
        let n = count.min(avail);
        let buf = entry.data[entry.pos..entry.pos + n].to_vec();
        entry.pos += n;
        Some(buf)
    }

    /// Read bytes from `fd` at a specific offset without changing position.
    pub fn pread(&self, fd: u32, count: usize, offset: u64) -> Option<Vec<u8>> {
        let entry = self.entries.get(&fd)?;
        let off = offset as usize;
        if off >= entry.data.len() {
            return Some(Vec::new());
        }
        let avail = entry.data.len() - off;
        let n = count.min(avail);
        Some(entry.data[off..off + n].to_vec())
    }

    /// Write bytes to `fd` at a specific offset without changing position.
    pub fn pwrite(&mut self, fd: u32, data: &[u8], offset: u64) -> Option<usize> {
        // Check if it's a pipe write
        {
            let entry = self.entries.get(&fd)?;
            if entry.pipe_write {
                return self.pipe_write(fd, data);
            }
        }
        let entry = self.entries.get_mut(&fd)?;
        let off = offset as usize;
        let end = off + data.len();
        if end > entry.data.len() {
            entry.data.resize(end, 0);
        }
        entry.data[off..end].copy_from_slice(data);
        Some(data.len())
    }

    /// Write bytes to fd, advancing position (for sys_write to file fds).
    pub fn write(&mut self, fd: u32, data: &[u8]) -> Option<usize> {
        // Check if it's a pipe write
        {
            let entry = self.entries.get(&fd)?;
            if entry.pipe_write {
                return self.pipe_write(fd, data);
            }
        }
        let entry = self.entries.get_mut(&fd)?;
        let pos = entry.pos;
        let end = pos + data.len();
        if end > entry.data.len() {
            entry.data.resize(end, 0);
        }
        entry.data[pos..end].copy_from_slice(data);
        entry.pos = end;
        Some(data.len())
    }

    /// Seek within an fd.  `whence`: 0=SET, 1=CUR, 2=END.
    pub fn lseek(&mut self, fd: u32, offset: i64, whence: u32) -> Option<u64> {
        let entry = self.entries.get_mut(&fd)?;
        let new_pos: i64 = match whence {
            0 => offset,                           // SEEK_SET
            1 => entry.pos as i64 + offset,        // SEEK_CUR
            2 => entry.data.len() as i64 + offset, // SEEK_END
            _ => return None,
        };
        if new_pos < 0 {
            return None;
        }
        entry.pos = (new_pos as usize).min(entry.data.len());
        Some(entry.pos as u64)
    }

    /// Get the data slice for an fd at a given offset (for file-backed mmap).
    pub fn get_data_at(&self, fd: u32, offset: u64, len: usize) -> Option<Vec<u8>> {
        let entry = self.entries.get(&fd)?;
        let off = offset as usize;
        if off >= entry.data.len() {
            return Some(vec![0u8; len]);
        }
        let avail = entry.data.len() - off;
        let n = len.min(avail);
        let mut buf = entry.data[off..off + n].to_vec();
        if buf.len() < len {
            buf.resize(len, 0);
        }
        Some(buf)
    }

    /// Export the fd table state as JSON for snapshot serialization.
    pub fn export_json(&self) -> serde_json::Value {
        let fds: Vec<serde_json::Value> = self
            .entries
            .iter()
            .map(|(fd, e)| {
                serde_json::json!({
                    "fd": *fd,
                    "path": e.path,
                    "data": base64_encode(&e.data),
                    "pos": e.pos,
                    "cloexec": e.fd_flags.cloexec,
                    "nonblock": e.fd_flags.nonblock,
                    "open_flags": e.fd_flags.open_flags,
                    "pipe_read": e.pipe_read,
                    "pipe_write": e.pipe_write,
                    "pipe_id": e.pipe_id,
                })
            })
            .collect();
        let pipes: Vec<serde_json::Value> = self
            .pipe_buffers
            .iter()
            .map(|(id, data)| {
                serde_json::json!({ "id": *id, "data": base64_encode(data) })
            })
            .collect();
        serde_json::json!({
            "fds": fds,
            "next_fd": self.next_fd,
            "next_pipe_id": self.next_pipe_id,
            "pipes": pipes,
        })
    }

    /// Import fd table state from JSON previously exported by `export_json`.
    pub fn import_json(val: &serde_json::Value) -> Self {
        let mut entries = HashMap::new();
        if let Some(fds) = val["fds"].as_array() {
            for f in fds {
                let fd = f["fd"].as_u64().unwrap_or(0) as u32;
                entries.insert(fd, FdEntry {
                    path: f["path"].as_str().unwrap_or("").to_string(),
                    data: base64_decode(f["data"].as_str().unwrap_or("")),
                    pos: f["pos"].as_u64().unwrap_or(0) as usize,
                    fd_flags: FdFlags {
                        cloexec: f["cloexec"].as_bool().unwrap_or(false),
                        nonblock: f["nonblock"].as_bool().unwrap_or(false),
                        open_flags: f["open_flags"].as_u64().unwrap_or(0) as u32,
                    },
                    pipe_read: f["pipe_read"].as_bool().unwrap_or(false),
                    pipe_write: f["pipe_write"].as_bool().unwrap_or(false),
                    pipe_id: f["pipe_id"].as_u64().map(|v| v as u32),
                });
            }
        }
        let mut pipe_buffers = HashMap::new();
        if let Some(pipes) = val["pipes"].as_array() {
            for p in pipes {
                let id = p["id"].as_u64().unwrap_or(0) as u32;
                pipe_buffers.insert(id, base64_decode(p["data"].as_str().unwrap_or("")));
            }
        }
        FdTable {
            entries,
            next_fd: val["next_fd"].as_u64().unwrap_or(3) as u32,
            next_pipe_id: val["next_pipe_id"].as_u64().unwrap_or(1) as u32,
            pipe_buffers,
        }
    }
}

/// Simple base64 encode (no padding, standard alphabet).
fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(n & 0x3F) as usize] as char);
        }
    }
    out
}

/// Simple base64 decode.
fn base64_decode(s: &str) -> Vec<u8> {
    fn val(c: u8) -> u32 {
        match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a' + 26) as u32,
            b'0'..=b'9' => (c - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => 0,
        }
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut i = 0;
    while i < bytes.len() {
        let a = val(bytes[i]);
        let b = if i + 1 < bytes.len() { val(bytes[i + 1]) } else { 0 };
        let c = if i + 2 < bytes.len() { val(bytes[i + 2]) } else { 0 };
        let d = if i + 3 < bytes.len() { val(bytes[i + 3]) } else { 0 };
        out.push(((a << 2) | (b >> 4)) as u8);
        if i + 2 < bytes.len() {
            out.push((((b & 0xF) << 4) | (c >> 2)) as u8);
        }
        if i + 3 < bytes.len() {
            out.push((((c & 0x3) << 6) | d) as u8);
        }
        i += 4;
    }
    out
}

impl Default for FdTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_list_and_access_tracking() {
        let mut vfs = VirtualFs::new();
        vfs.add_file("/etc/hostname", b"binb\n".to_vec());
        vfs.add_file("/tmp/a", b"x".to_vec());
        let listed = vfs.list_in_memory_files();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].0, "/etc/hostname");
        assert!(vfs.list_accessed_paths().is_empty());
        assert_eq!(vfs.read_file("/etc/hostname").unwrap(), b"binb\n");
        assert_eq!(vfs.list_accessed_paths(), vec!["/etc/hostname".to_string()]);
        assert!(vfs.exists("/tmp/a"));
        assert_eq!(
            vfs.list_accessed_paths(),
            vec!["/etc/hostname".to_string(), "/tmp/a".to_string()]
        );
    }

    #[test]
    fn fd_table_list_sorted() {
        let mut t = FdTable::new();
        let a = t.open("/a".into(), b"1".to_vec(), 0);
        let b = t.open("/b".into(), b"22".to_vec(), 0);
        let list = t.list();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].0, a.min(b));
        assert_eq!(list[1].0, a.max(b));
    }

    #[test]
    fn sysroot_listing_includes_bundled_glibc_files() {
        let root = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../binb-exec/testdata/sysroots/glibc-x64-min"
        );
        if !std::path::Path::new(root)
            .join("lib64/ld-linux-x86-64.so.2")
            .is_file()
        {
            eprintln!("skip: bundled glibc sysroot missing");
            return;
        }
        let vfs = VirtualFs::with_sysroot(root);
        let entries = vfs.list_sysroot_entries(64);
        assert!(
            entries.iter().any(|(p, _, d)| p == "/lib64" && *d),
            "entries={entries:?}"
        );
        assert!(
            entries
                .iter()
                .any(|(p, sz, d)| p.ends_with("libc.so.6") && !*d && *sz > 0),
            "entries={entries:?}"
        );
        let ld = vfs
            .read_file("/lib64/ld-linux-x86-64.so.2")
            .expect("ld.so via sysroot");
        assert!(ld.starts_with(b"\x7fELF"));
        assert!(vfs
            .list_accessed_paths()
            .iter()
            .any(|p| p.contains("ld-linux")));
    }
}
