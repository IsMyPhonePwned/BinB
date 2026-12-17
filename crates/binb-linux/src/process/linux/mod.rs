//! Linux syscall implementations (x86-64, i386, ARM64 ABIs).
//! One module per syscall or group; dispatch remains in the parent syscall module.
//!
//! Each implementation module carries its own unit tests (`#[cfg(test)]`).

#[cfg(test)]
pub(crate) mod test_support;

pub(crate) mod access;
pub(crate) mod arch_prctl;
pub(crate) mod brk;
pub(crate) mod chdir;
pub(crate) mod close;
pub(crate) mod common;
pub(crate) mod clock_getres;
pub(crate) mod clock_gettime;
pub(crate) mod dup;
pub(crate) mod dup2;
pub(crate) mod dup3;
pub(crate) mod eventfd;
pub(crate) mod fcntl;
pub(crate) mod fstat;
pub(crate) mod getcwd;
pub(crate) mod getdents64;
pub(crate) mod getrandom;
pub(crate) mod getresgid;
pub(crate) mod getresuid;
pub(crate) mod getrlimit;
pub(crate) mod gettimeofday;
pub(crate) mod getrusage;
pub(crate) mod ioctl;
pub(crate) mod lseek;
pub(crate) mod memfd_create;
pub(crate) mod mprotect;
pub(crate) mod mremap;
pub(crate) mod mmap;
pub(crate) mod munmap;
pub(crate) mod openat;
pub(crate) mod pipe;
pub(crate) mod pread64;
pub(crate) mod prctl;
pub(crate) mod prlimit64;
pub(crate) mod pwrite64;
pub(crate) mod read;
pub(crate) mod readlink;
pub(crate) mod readv;
pub(crate) mod sched_getaffinity;
pub(crate) mod set_thread_area;
pub(crate) mod stat;
pub(crate) mod statfs;
pub(crate) mod statx;
pub(crate) mod sysinfo;
pub(crate) mod time;
pub(crate) mod umask;
pub(crate) mod uname;
pub(crate) mod write;
pub(crate) mod writev;

pub mod network;
