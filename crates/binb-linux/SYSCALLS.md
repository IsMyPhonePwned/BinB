# BinB Linux syscall coverage

Status legend:

| Status | Meaning |
| --- | --- |
| **real** | Behaves usefully for common guest paths (not a no-op stub). |
| **mvp** | Milestone MVP: correct enough for tests / musl / glibc smoke; not Linux-parity. |
| **stub** | Returns success / fixed value; side effects missing or partial. |
| **enosys** | Returns `-ENOSYS` (`-38`). |

This table is maintained by hand and checked by `process::tests::syscall_coverage_matrix_consistency`
so numbers claimed `real` / `mvp` are not still on the generic ENOSYS path.

## x86-64 (selected)

| Nr | Name | Status |
| --- | --- | --- |
| 0 | read | real |
| 1 | write | real |
| 2 | open | real |
| 3 | close | real |
| 7 | poll | mvp |
| 9 | mmap | real |
| 12 | brk | real |
| 13 | rt_sigaction | mvp |
| 14 | rt_sigprocmask | mvp |
| 15 | rt_sigreturn | mvp |
| 23 | select | mvp |
| 39 | getpid | real |
| 56 | clone | mvp |
| 57 | fork | mvp |
| 58 | vfork | mvp |
| 59 | execve | mvp |
| 60 | exit | real |
| 61 | wait4 | mvp |
| 63 | uname | real |
| 131 | sigaltstack | mvp |
| 186 | gettid | real |
| 202 | futex | mvp |
| 213 | epoll_create | mvp |
| 218 | set_tid_address | mvp |
| 231 | exit_group | real |
| 232 | epoll_wait | mvp |
| 233 | epoll_ctl | mvp |
| 270 | pselect6 | mvp |
| 271 | ppoll | mvp |
| 273 | set_robust_list | mvp |
| 274 | get_robust_list | mvp |
| 281 | epoll_pwait | mvp |
| 291 | epoll_create1 | mvp |
| 322 | execveat | mvp |
| 435 | clone3 | mvp |

## i386 (selected)

| Nr | Name | Status |
| --- | --- | --- |
| 11 | execve | mvp |
| 120 | clone | mvp |
| 142 | _newselect | mvp |
| 168 | poll | mvp |
| 173 | rt_sigreturn | mvp |
| 174 | rt_sigaction | mvp |
| 175 | rt_sigprocmask | mvp |
| 240 | futex | mvp |

## aarch64 (selected)

| Nr | Name | Status |
| --- | --- | --- |
| 20 | epoll_create1 | mvp |
| 21 | epoll_ctl | mvp |
| 22 | epoll_pwait | mvp |
| 72 | pselect6 | mvp |
| 73 | ppoll | mvp |
| 93 | exit | real |
| 96 | set_tid_address | mvp |
| 98 | futex | mvp |
| 132 | sigaltstack | mvp |
| 134 | rt_sigaction | mvp |
| 135 | rt_sigprocmask | mvp |
| 139 | rt_sigreturn | mvp |
| 172 | getpid | real |
| 178 | gettid | real |
| 220 | clone | mvp |
| 221 | execve | mvp |

Full OS milestone notes: cooperative threads + futex wait queues, in-VM fork (memory copy),
execve via `binb-elf` reload, vDSO stubs (`AT_SYSINFO_EHDR`), fault→signal delivery.
