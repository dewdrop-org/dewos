#!/usr/bin/env python3
"""Cross-check kernel/00_uabi/*.dew constants and struct layouts against host Linux C headers."""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
UABI_DIR = ROOT / "kernel" / "00_uabi"

CONST_RE = re.compile(
    r"^\s*pub\s+const\s+([A-Z0-9_]+)\s*:\s*(?:U8|U16|U32|I32|U64|I64|USize)\s*=\s*(-?(?:0x[0-9A-Fa-f_]+|\d+))(?:u8|u16|u32|i32|u64|i64|usize)\b"
)

C_PROBE = r"""
#define _GNU_SOURCE
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <poll.h>
#include <termios.h>
#include <elf.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <linux/sched.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <asm/prctl.h>
#include <asm/unistd_64.h>
#include <linux/auxvec.h>
#include <linux/fb.h>
#include <linux/input.h>
#include <sys/timerfd.h>
#include <drm/drm_mode.h>
#include <drm/virtgpu_drm.h>
#include <linux/vfio.h>
#include <linux/memfd.h>
#include <linux/virtio_ids.h>
#include <linux/virtio_gpu.h>
#include <linux/virtio_input.h>
#include <drm/drm.h>
#include <sys/eventfd.h>
#include <sys/un.h>

#define P(name, val) printf("%s=%lld\n", name, (long long)(val))

int main(void) {
    /* Core errno values */
    P("EPERM", EPERM);
    P("ENOENT", ENOENT);
    P("ESRCH", ESRCH);
    P("EINTR", EINTR);
    P("EIO", EIO);
    P("ENXIO", ENXIO);
    P("E2BIG", E2BIG);
    P("ENOEXEC", ENOEXEC);
    P("EBADF", EBADF);
    P("ECHILD", ECHILD);
    P("EAGAIN", EAGAIN);
    P("ENOMEM", ENOMEM);
    P("EACCES", EACCES);
    P("EFAULT", EFAULT);
    P("EBUSY", EBUSY);
    P("EEXIST", EEXIST);
    P("EXDEV", EXDEV);
    P("ENODEV", ENODEV);
    P("ENOTDIR", ENOTDIR);
    P("EISDIR", EISDIR);
    P("EINVAL", EINVAL);
    P("ENFILE", ENFILE);
    P("EMFILE", EMFILE);
    P("ENOTTY", ENOTTY);
    P("EFBIG", EFBIG);
    P("ENOSPC", ENOSPC);
    P("ESPIPE", ESPIPE);
    P("EROFS", EROFS);
    P("EMLINK", EMLINK);
    P("EPIPE", EPIPE);
    P("ERANGE", ERANGE);
    P("EDEADLK", EDEADLK);
    P("ENAMETOOLONG", ENAMETOOLONG);
    P("ENOSYS", ENOSYS);
    P("ENOTEMPTY", ENOTEMPTY);
    P("ELOOP", ELOOP);
    P("EOVERFLOW", EOVERFLOW);
    P("EOPNOTSUPP", EOPNOTSUPP);
    P("ECONNRESET", ECONNRESET);
    P("ENOBUFS", ENOBUFS);
    P("EISCONN", EISCONN);
    P("ENOTCONN", ENOTCONN);
    P("ETIMEDOUT", ETIMEDOUT);
    P("ECONNREFUSED", ECONNREFUSED);
    P("EINPROGRESS", EINPROGRESS);

    /* mmap / mprotect flags */
    P("PROT_NONE", PROT_NONE);
    P("PROT_READ", PROT_READ);
    P("PROT_WRITE", PROT_WRITE);
    P("PROT_EXEC", PROT_EXEC);
    P("MAP_SHARED", MAP_SHARED);
    P("MAP_PRIVATE", MAP_PRIVATE);
    P("MAP_FIXED", MAP_FIXED);
    P("MAP_ANONYMOUS", MAP_ANONYMOUS);
    P("MAP_FIXED_NOREPLACE", MAP_FIXED_NOREPLACE);

    /* ELF64 constants & struct sizes */
    P("PT_NULL", PT_NULL);
    P("PT_LOAD", PT_LOAD);
    P("PT_DYNAMIC", PT_DYNAMIC);
    P("PT_INTERP", PT_INTERP);
    P("PT_NOTE", PT_NOTE);
    P("PT_PHDR", PT_PHDR);
    P("PT_TLS", PT_TLS);
    P("PT_GNU_STACK", PT_GNU_STACK);
    P("PT_GNU_RELRO", PT_GNU_RELRO);
    P("PF_X", PF_X);
    P("PF_W", PF_W);
    P("PF_R", PF_R);
    P("ET_EXEC", ET_EXEC);
    P("ET_DYN", ET_DYN);
    P("EM_X86_64", EM_X86_64);
    P("EM_AARCH64", EM_AARCH64);
    P("EM_RISCV", EM_RISCV);
    P("ELF64_EHDR_SIZE", sizeof(Elf64_Ehdr));
    P("ELF64_PHDR_SIZE", sizeof(Elf64_Phdr));
    P("AT_NULL", AT_NULL);
    P("AT_PHDR", AT_PHDR);
    P("AT_PHENT", AT_PHENT);
    P("AT_PHNUM", AT_PHNUM);
    P("AT_PAGESZ", AT_PAGESZ);
    P("AT_BASE", AT_BASE);
    P("AT_ENTRY", AT_ENTRY);
    P("AT_UID", AT_UID);
    P("AT_EUID", AT_EUID);
    P("AT_GID", AT_GID);
    P("AT_EGID", AT_EGID);
    P("AT_RANDOM", AT_RANDOM);
    P("AT_SECURE", AT_SECURE);
    P("AT_SYSINFO_EHDR", AT_SYSINFO_EHDR);

    /* Key x86_64 syscall numbers */
    P("SYS_X86_READ", __NR_read);
    P("SYS_X86_WRITE", __NR_write);
    P("SYS_X86_OPEN", __NR_open);
    P("SYS_X86_CLOSE", __NR_close);
    P("SYS_X86_STAT", __NR_stat);
    P("SYS_X86_FSTAT", __NR_fstat);
    P("SYS_X86_LSTAT", __NR_lstat);
    P("SYS_X86_POLL", __NR_poll);
    P("SYS_X86_LSEEK", __NR_lseek);
    P("SYS_X86_MMAP", __NR_mmap);
    P("SYS_X86_MPROTECT", __NR_mprotect);
    P("SYS_X86_MUNMAP", __NR_munmap);
    P("SYS_X86_BRK", __NR_brk);
    P("SYS_X86_RT_SIGACTION", __NR_rt_sigaction);
    P("SYS_X86_RT_SIGPROCMASK", __NR_rt_sigprocmask);
    P("SYS_X86_RT_SIGRETURN", __NR_rt_sigreturn);
    P("SYS_X86_IOCTL", __NR_ioctl);
    P("SYS_X86_READV", __NR_readv);
    P("SYS_X86_WRITEV", __NR_writev);
    P("SYS_X86_ACCESS", __NR_access);
    P("SYS_X86_PIPE", __NR_pipe);
    P("SYS_X86_SCHED_YIELD", __NR_sched_yield);
    P("SYS_X86_MREMAP", __NR_mremap);
    P("SYS_X86_DUP", __NR_dup);
    P("SYS_X86_READLINK", __NR_readlink);
    P("SYS_X86_UMASK", __NR_umask);
    P("SYS_X86_GETTIMEOFDAY", __NR_gettimeofday);
    P("SYS_X86_GETRLIMIT", __NR_getrlimit);
    P("SYS_X86_SETPGID", __NR_setpgid);
    P("SYS_X86_GETPGRP", __NR_getpgrp);
    P("SYS_X86_SETSID", __NR_setsid);
    P("SYS_X86_GETPGID", __NR_getpgid);
    P("SYS_X86_GETSID", __NR_getsid);
    P("SYS_X86_SIGALTSTACK", __NR_sigaltstack);
    P("SYS_X86_PRCTL", __NR_prctl);
    P("SYS_X86_GETTID", __NR_gettid);
    P("SYS_X86_CLOCK_GETRES", __NR_clock_getres);
    P("SYS_X86_TGKILL", __NR_tgkill);
    P("SYS_X86_READLINKAT", __NR_readlinkat);
    P("SYS_X86_SET_ROBUST_LIST", __NR_set_robust_list);
    P("SYS_X86_PRLIMIT64", __NR_prlimit64);
    P("SYS_X86_DUP2", __NR_dup2);
    P("SYS_X86_NANOSLEEP", __NR_nanosleep);
    P("SYS_X86_GETPID", __NR_getpid);
    P("SYS_X86_SOCKET", __NR_socket);
    P("SYS_X86_CONNECT", __NR_connect);
    P("SYS_X86_ACCEPT", __NR_accept);
    P("SYS_X86_SENDTO", __NR_sendto);
    P("SYS_X86_RECVFROM", __NR_recvfrom);
    P("SYS_X86_SENDMSG", __NR_sendmsg);
    P("SYS_X86_RECVMSG", __NR_recvmsg);
    P("SYS_X86_SHUTDOWN", __NR_shutdown);
    P("SYS_X86_BIND", __NR_bind);
    P("SYS_X86_LISTEN", __NR_listen);
    P("SYS_X86_GETSOCKNAME", __NR_getsockname);
    P("SYS_X86_GETPEERNAME", __NR_getpeername);
    P("SYS_X86_SOCKETPAIR", __NR_socketpair);
    P("SYS_X86_UNSHARE", __NR_unshare);
    P("SYS_X86_ACCEPT4", __NR_accept4);
    P("SYS_X86_SETNS", __NR_setns);
    P("SYS_X86_PIDFD_SEND_SIGNAL", __NR_pidfd_send_signal);
    P("SYS_X86_PIDFD_OPEN", __NR_pidfd_open);
    P("SYS_X86_SETSOCKOPT", __NR_setsockopt);
    P("SYS_X86_GETSOCKOPT", __NR_getsockopt);
    P("SYS_X86_CLONE", __NR_clone);
    P("SYS_X86_FORK", __NR_fork);
    P("SYS_X86_VFORK", __NR_vfork);
    P("SYS_X86_EXECVE", __NR_execve);
    P("SYS_X86_EXIT", __NR_exit);
    P("SYS_X86_WAIT4", __NR_wait4);
    P("SYS_X86_KILL", __NR_kill);
    P("SYS_X86_UNAME", __NR_uname);
    P("SYS_X86_FCNTL", __NR_fcntl);
    P("SYS_X86_GETCWD", __NR_getcwd);
    P("SYS_X86_CHDIR", __NR_chdir);
    P("SYS_X86_MKDIR", __NR_mkdir);
    P("SYS_X86_UNLINK", __NR_unlink);
    P("SYS_X86_GETUID", __NR_getuid);
    P("SYS_X86_GETGID", __NR_getgid);
    P("SYS_X86_GETEUID", __NR_geteuid);
    P("SYS_X86_GETEGID", __NR_getegid);
    P("SYS_X86_GETPPID", __NR_getppid);
    P("SYS_X86_ARCH_PRCTL", __NR_arch_prctl);
    P("SYS_X86_FUTEX", __NR_futex);
    P("SYS_X86_GETDENTS64", __NR_getdents64);
    P("SYS_X86_SET_TID_ADDRESS", __NR_set_tid_address);
    P("SYS_X86_CLOCK_GETTIME", __NR_clock_gettime);
    P("SYS_X86_EXIT_GROUP", __NR_exit_group);
    P("SYS_X86_OPENAT", __NR_openat);
    P("SYS_X86_NEWFSTATAT", __NR_newfstatat);
    P("SYS_X86_PPOLL", __NR_ppoll);
    P("SYS_X86_EPOLL_CREATE1", __NR_epoll_create1);
    P("SYS_X86_DUP3", __NR_dup3);
    P("SYS_X86_PIPE2", __NR_pipe2);
    P("SYS_X86_GETRANDOM", __NR_getrandom);
    P("SYS_X86_CLONE3", __NR_clone3);
    P("SYS_X86_PREAD64", __NR_pread64);
    P("SYS_X86_PWRITE64", __NR_pwrite64);
    P("SYS_X86_RENAME", __NR_rename);
    P("SYS_X86_EPOLL_WAIT", __NR_epoll_wait);
    P("SYS_X86_EPOLL_CTL", __NR_epoll_ctl);
    P("SYS_X86_MKDIRAT", __NR_mkdirat);
    P("SYS_X86_UNLINKAT", __NR_unlinkat);
    P("SYS_X86_RENAMEAT", __NR_renameat);
    P("SYS_X86_RENAMEAT2", __NR_renameat2);
    P("SYS_X86_FACCESSAT", __NR_faccessat);
    P("SYS_X86_EPOLL_PWAIT", __NR_epoll_pwait);
    P("SYS_X86_MADVISE", __NR_madvise);
    P("SYS_X86_FSYNC", __NR_fsync);
    P("SYS_X86_FDATASYNC", __NR_fdatasync);
    P("SYS_X86_FTRUNCATE", __NR_ftruncate);
    P("SYS_X86_FCHMOD", __NR_fchmod);
    P("SYS_X86_OPENAT2", __NR_openat2);
    P("SYS_X86_EVENTFD2", __NR_eventfd2);
    P("SYS_X86_MEMFD_CREATE", __NR_memfd_create);
    P("SYS_X86_SCHED_GETAFFINITY", __NR_sched_getaffinity);
    P("SYS_X86_CLOCK_NANOSLEEP", __NR_clock_nanosleep);

    /* Signals */
    P("SIGHUP", SIGHUP);
    P("SIGINT", SIGINT);
    P("SIGQUIT", SIGQUIT);
    P("SIGILL", SIGILL);
    P("SIGTRAP", SIGTRAP);
    P("SIGABRT", SIGABRT);
    P("SIGBUS", SIGBUS);
    P("SIGFPE", SIGFPE);
    P("SIGKILL", SIGKILL);
    P("SIGUSR1", SIGUSR1);
    P("SIGSEGV", SIGSEGV);
    P("SIGUSR2", SIGUSR2);
    P("SIGPIPE", SIGPIPE);
    P("SIGALRM", SIGALRM);
    P("SIGTERM", SIGTERM);
    P("SIGCHLD", SIGCHLD);
    P("SIGCONT", SIGCONT);
    P("SIGSTOP", SIGSTOP);
    P("SIGTSTP", SIGTSTP);

    /* POSIX seek / dirent / FB / TTY / poll / fcntl / arch_prctl constants & structs */
    P("UABI_SEEK_SET", SEEK_SET);
    P("UABI_SEEK_CUR", SEEK_CUR);
    P("UABI_SEEK_END", SEEK_END);
    P("UABI_DT_CHR", DT_CHR);
    P("UABI_DT_DIR", DT_DIR);
    P("UABI_DT_REG", DT_REG);
    P("UABI_FBIOGET_VSCREENINFO", FBIOGET_VSCREENINFO);
    P("UABI_FBIOPUT_VSCREENINFO", FBIOPUT_VSCREENINFO);
    P("UABI_FBIOGET_FSCREENINFO", FBIOGET_FSCREENINFO);
    P("UABI_FBIOPAN_DISPLAY", FBIOPAN_DISPLAY);
    P("UABI_FB_FIX_INFO_SIZE", sizeof(struct fb_fix_screeninfo));
    P("UABI_FB_VAR_INFO_SIZE", sizeof(struct fb_var_screeninfo));
    P("UABI_EFD_SEMAPHORE", EFD_SEMAPHORE);
    P("UABI_EFD_NONBLOCK", EFD_NONBLOCK);
    P("UABI_EFD_CLOEXEC", EFD_CLOEXEC);
    P("UABI_MFD_CLOEXEC", MFD_CLOEXEC);
    P("UABI_MFD_ALLOW_SEALING", MFD_ALLOW_SEALING);
    P("UABI_F_ADD_SEALS", F_ADD_SEALS);
    P("UABI_F_GET_SEALS", F_GET_SEALS);
    P("UABI_F_SEAL_SEAL", F_SEAL_SEAL);
    P("UABI_F_SEAL_SHRINK", F_SEAL_SHRINK);
    P("UABI_F_SEAL_GROW", F_SEAL_GROW);
    P("UABI_F_SEAL_WRITE", F_SEAL_WRITE);
    P("UABI_F_SEAL_FUTURE_WRITE", F_SEAL_FUTURE_WRITE);
    P("UABI_SOCKADDR_UN_SIZE", sizeof(struct sockaddr_un));
    P("UABI_UNIX_PATH_MAX", sizeof(((struct sockaddr_un *)0)->sun_path));
    P("UABI_EV_SYN", EV_SYN);
    P("UABI_EV_KEY", EV_KEY);
    P("UABI_EV_REL", EV_REL);
    P("UABI_EV_ABS", EV_ABS);
    P("UABI_EV_MAX", EV_MAX);
    P("UABI_SYN_REPORT", SYN_REPORT);
    P("UABI_SYN_DROPPED", SYN_DROPPED);
    P("UABI_REL_X", REL_X);
    P("UABI_REL_Y", REL_Y);
    P("UABI_REL_WHEEL", REL_WHEEL);
    P("UABI_ABS_X", ABS_X);
    P("UABI_ABS_Y", ABS_Y);
    P("UABI_BTN_LEFT", BTN_LEFT);
    P("UABI_BTN_RIGHT", BTN_RIGHT);
    P("UABI_BTN_MIDDLE", BTN_MIDDLE);
    P("UABI_INPUT_EVENT_SIZE", sizeof(struct input_event));
    P("VIRTIO_DEV_GPU", VIRTIO_ID_GPU);
    P("VIRTIO_DEV_INPUT", VIRTIO_ID_INPUT);
    P("VIRTIO_GPU_CMD_GET_DISPLAY_INFO", VIRTIO_GPU_CMD_GET_DISPLAY_INFO);
    P("VIRTIO_GPU_CMD_RESOURCE_CREATE_2D", VIRTIO_GPU_CMD_RESOURCE_CREATE_2D);
    P("VIRTIO_GPU_CMD_RESOURCE_UNREF", VIRTIO_GPU_CMD_RESOURCE_UNREF);
    P("VIRTIO_GPU_CMD_SET_SCANOUT", VIRTIO_GPU_CMD_SET_SCANOUT);
    P("VIRTIO_GPU_CMD_RESOURCE_FLUSH", VIRTIO_GPU_CMD_RESOURCE_FLUSH);
    P("VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D", VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D);
    P("VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING", VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING);
    P("VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING", VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING);
    P("VIRTIO_GPU_CMD_GET_CAPSET_INFO", VIRTIO_GPU_CMD_GET_CAPSET_INFO);
    P("VIRTIO_GPU_CMD_GET_CAPSET", VIRTIO_GPU_CMD_GET_CAPSET);
    P("VIRTIO_GPU_CMD_RESOURCE_CREATE_BLOB", VIRTIO_GPU_CMD_RESOURCE_CREATE_BLOB);
    P("VIRTIO_GPU_CMD_SET_SCANOUT_BLOB", VIRTIO_GPU_CMD_SET_SCANOUT_BLOB);
    P("VIRTIO_GPU_CMD_CTX_CREATE", VIRTIO_GPU_CMD_CTX_CREATE);
    P("VIRTIO_GPU_CMD_CTX_DESTROY", VIRTIO_GPU_CMD_CTX_DESTROY);
    P("VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE", VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE);
    P("VIRTIO_GPU_CMD_CTX_DETACH_RESOURCE", VIRTIO_GPU_CMD_CTX_DETACH_RESOURCE);
    P("VIRTIO_GPU_CMD_RESOURCE_CREATE_3D", VIRTIO_GPU_CMD_RESOURCE_CREATE_3D);
    P("VIRTIO_GPU_CMD_TRANSFER_TO_HOST_3D", VIRTIO_GPU_CMD_TRANSFER_TO_HOST_3D);
    P("VIRTIO_GPU_CMD_TRANSFER_FROM_HOST_3D", VIRTIO_GPU_CMD_TRANSFER_FROM_HOST_3D);
    P("VIRTIO_GPU_CMD_SUBMIT_3D", VIRTIO_GPU_CMD_SUBMIT_3D);
    P("VIRTIO_GPU_CMD_RESOURCE_MAP_BLOB", VIRTIO_GPU_CMD_RESOURCE_MAP_BLOB);
    P("VIRTIO_GPU_CMD_RESOURCE_UNMAP_BLOB", VIRTIO_GPU_CMD_RESOURCE_UNMAP_BLOB);
    P("VIRTIO_GPU_RESP_OK_NODATA", VIRTIO_GPU_RESP_OK_NODATA);
    P("VIRTIO_GPU_RESP_OK_DISPLAY_INFO", VIRTIO_GPU_RESP_OK_DISPLAY_INFO);
    P("VIRTIO_GPU_RESP_ERR_UNSPEC", VIRTIO_GPU_RESP_ERR_UNSPEC);
    P("VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM", VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM);
    P("VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM", VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM);
    P("VIRTIO_GPU_FLAG_FENCE", VIRTIO_GPU_FLAG_FENCE);
    P("VIRTIO_GPU_MAX_SCANOUTS", VIRTIO_GPU_MAX_SCANOUTS);
    P("VIRTIO_GPU_F_VIRGL", VIRTIO_GPU_F_VIRGL);
    P("VIRTIO_GPU_F_EDID", VIRTIO_GPU_F_EDID);
    P("VIRTIO_GPU_F_RESOURCE_UUID", VIRTIO_GPU_F_RESOURCE_UUID);
    P("VIRTIO_GPU_F_RESOURCE_BLOB", VIRTIO_GPU_F_RESOURCE_BLOB);
    P("VIRTIO_GPU_F_CONTEXT_INIT", VIRTIO_GPU_F_CONTEXT_INIT);
    P("UABI_DRM_IOCTL_VERSION", DRM_IOCTL_VERSION);
    P("UABI_DRM_IOCTL_GET_CAP", DRM_IOCTL_GET_CAP);
    P("UABI_DRM_IOCTL_PRIME_HANDLE_TO_FD", DRM_IOCTL_PRIME_HANDLE_TO_FD);
    P("UABI_DRM_IOCTL_PRIME_FD_TO_HANDLE", DRM_IOCTL_PRIME_FD_TO_HANDLE);
    P("UABI_DRM_IOCTL_VIRTGPU_MAP", DRM_IOCTL_VIRTGPU_MAP);
    P("UABI_DRM_IOCTL_VIRTGPU_EXECBUFFER", DRM_IOCTL_VIRTGPU_EXECBUFFER);
    P("UABI_DRM_IOCTL_VIRTGPU_GETPARAM", DRM_IOCTL_VIRTGPU_GETPARAM);
    P("UABI_DRM_IOCTL_VIRTGPU_WAIT", DRM_IOCTL_VIRTGPU_WAIT);
#ifdef DRM_VIRTGPU_BLOB_FLAG_HINT_DEFER_MAPPING
    P("UABI_DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB", DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB);
#else
    P("UABI_DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB_V1", DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB);
#endif
    P("UABI_DRM_IOCTL_VIRTGPU_CONTEXT_INIT", DRM_IOCTL_VIRTGPU_CONTEXT_INIT);
    P("UABI_DRM_IOCTL_MODE_GETRESOURCES", DRM_IOCTL_MODE_GETRESOURCES);
    P("UABI_DRM_IOCTL_MODE_GETCRTC", DRM_IOCTL_MODE_GETCRTC);
    P("UABI_DRM_IOCTL_MODE_SETCRTC", DRM_IOCTL_MODE_SETCRTC);
    P("UABI_DRM_IOCTL_MODE_GETENCODER", DRM_IOCTL_MODE_GETENCODER);
    P("UABI_DRM_IOCTL_MODE_GETCONNECTOR", DRM_IOCTL_MODE_GETCONNECTOR);
    P("UABI_DRM_IOCTL_MODE_ADDFB", DRM_IOCTL_MODE_ADDFB);
    P("UABI_DRM_IOCTL_MODE_RMFB", DRM_IOCTL_MODE_RMFB);
    P("UABI_DRM_IOCTL_MODE_PAGE_FLIP", DRM_IOCTL_MODE_PAGE_FLIP);
    P("UABI_DRM_IOCTL_MODE_DIRTYFB", DRM_IOCTL_MODE_DIRTYFB);
    P("UABI_DRM_IOCTL_MODE_CREATE_DUMB", DRM_IOCTL_MODE_CREATE_DUMB);
    P("UABI_DRM_IOCTL_MODE_MAP_DUMB", DRM_IOCTL_MODE_MAP_DUMB);
    P("UABI_DRM_IOCTL_MODE_DESTROY_DUMB", DRM_IOCTL_MODE_DESTROY_DUMB);
    P("UABI_DRM_IOCTL_MODE_ADDFB2", DRM_IOCTL_MODE_ADDFB2);
    P("UABI_DRM_IOCTL_SYNCOBJ_CREATE", DRM_IOCTL_SYNCOBJ_CREATE);
    P("UABI_DRM_IOCTL_SYNCOBJ_DESTROY", DRM_IOCTL_SYNCOBJ_DESTROY);
    P("UABI_DRM_IOCTL_SYNCOBJ_WAIT", DRM_IOCTL_SYNCOBJ_WAIT);
    P("UABI_DRM_IOCTL_SYNCOBJ_RESET", DRM_IOCTL_SYNCOBJ_RESET);
    P("UABI_DRM_IOCTL_SYNCOBJ_SIGNAL", DRM_IOCTL_SYNCOBJ_SIGNAL);
    P("UABI_TFD_NONBLOCK", TFD_NONBLOCK);
    P("UABI_TFD_CLOEXEC", TFD_CLOEXEC);
    P("UABI_TFD_TIMER_ABSTIME", TFD_TIMER_ABSTIME);
    P("UABI_SO_PEERCRED", SO_PEERCRED);
    P("UABI_UCRED_SIZE", sizeof(struct ucred));
    P("UABI_VFIO_GET_API_VERSION", VFIO_GET_API_VERSION);
    P("UABI_VFIO_CHECK_EXTENSION", VFIO_CHECK_EXTENSION);
    P("UABI_VFIO_SET_IOMMU", VFIO_SET_IOMMU);
    P("UABI_VFIO_DEVICE_GET_INFO", VFIO_DEVICE_GET_INFO);
    P("UABI_VFIO_DEVICE_GET_REGION_INFO", VFIO_DEVICE_GET_REGION_INFO);
    P("UABI_VFIO_DEVICE_RESET", VFIO_DEVICE_RESET);
    P("UABI_VFIO_IOMMU_GET_INFO", VFIO_IOMMU_GET_INFO);
    P("UABI_VFIO_IOMMU_MAP_DMA", VFIO_IOMMU_MAP_DMA);
    P("UABI_VFIO_IOMMU_UNMAP_DMA", VFIO_IOMMU_UNMAP_DMA);
    P("UABI_VFIO_TYPE1_IOMMU", VFIO_TYPE1_IOMMU);
    P("UABI_VFIO_TYPE1V2_IOMMU", VFIO_TYPE1v2_IOMMU);
    P("UABI_VFIO_DMA_MAP_FLAG_READ", VFIO_DMA_MAP_FLAG_READ);
    P("UABI_VFIO_DMA_MAP_FLAG_WRITE", VFIO_DMA_MAP_FLAG_WRITE);
    P("UABI_VFIO_REGION_INFO_FLAG_READ", VFIO_REGION_INFO_FLAG_READ);
    P("UABI_VFIO_REGION_INFO_FLAG_WRITE", VFIO_REGION_INFO_FLAG_WRITE);
    P("UABI_VFIO_REGION_INFO_FLAG_MMAP", VFIO_REGION_INFO_FLAG_MMAP);
    P("UABI_TFD_TIMER_CANCEL_ON_SET", TFD_TIMER_CANCEL_ON_SET);
    P("UABI_DRM_SYNCOBJ_CREATE_SIGNALED", DRM_SYNCOBJ_CREATE_SIGNALED);
    P("UABI_DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL", DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL);
    P("UABI_VIRTGPU_PARAM_3D_FEATURES", VIRTGPU_PARAM_3D_FEATURES);
    P("UABI_VIRTGPU_PARAM_CAPSET_QUERY_FIX", VIRTGPU_PARAM_CAPSET_QUERY_FIX);
    P("UABI_VIRTGPU_PARAM_RESOURCE_BLOB", VIRTGPU_PARAM_RESOURCE_BLOB);
    P("UABI_VIRTGPU_PARAM_HOST_VISIBLE", VIRTGPU_PARAM_HOST_VISIBLE);
    P("UABI_VIRTGPU_PARAM_CROSS_DEVICE", VIRTGPU_PARAM_CROSS_DEVICE);
    P("UABI_VIRTGPU_PARAM_CONTEXT_INIT", VIRTGPU_PARAM_CONTEXT_INIT);
    P("UABI_VIRTGPU_PARAM_SUPPORTED_CAPSET_IDS", VIRTGPU_PARAM_SUPPORTED_CAPSET_IDs);
    P("ETIME", ETIME);
    P("SYS_X86_TIMERFD_CREATE", __NR_timerfd_create);
    P("SYS_X86_TIMERFD_SETTIME", __NR_timerfd_settime);
    P("SYS_X86_TIMERFD_GETTIME", __NR_timerfd_gettime);
    P("UABI_TCGETS", TCGETS);
    P("UABI_TCSETS", TCSETS);
    P("UABI_TIOCGWINSZ", TIOCGWINSZ);
    P("UABI_TIOCSWINSZ", TIOCSWINSZ);
    P("SIGWINCH", SIGWINCH);
    P("UABI_TIOCGPTN", TIOCGPTN);
    P("UABI_TIOCSPTLCK", TIOCSPTLCK);
    P("UABI_O_TRUNC", O_TRUNC);
    P("UABI_WINSIZE_SIZE", sizeof(struct winsize));
    P("UABI_POLLIN", POLLIN);
    P("UABI_POLLOUT", POLLOUT);
    P("UABI_POLLERR", POLLERR);
    P("UABI_POLLHUP", POLLHUP);
    P("UABI_POLLNVAL", POLLNVAL);
    P("UABI_POLLFD_SIZE", sizeof(struct pollfd));
    P("UABI_IOVEC_SIZE", sizeof(struct iovec));
    P("UABI_F_DUPFD", F_DUPFD);
    P("UABI_F_GETFD", F_GETFD);
    P("UABI_F_SETFD", F_SETFD);
    P("UABI_F_GETFL", F_GETFL);
    P("UABI_F_SETFL", F_SETFL);
    P("UABI_F_DUPFD_CLOEXEC", F_DUPFD_CLOEXEC);
    P("UABI_FD_CLOEXEC", FD_CLOEXEC);
    P("UABI_ARCH_SET_FS", ARCH_SET_FS);
    P("UABI_ARCH_GET_FS", ARCH_GET_FS);

    /* Socket / net UABI constants & struct sizes */
    P("UABI_AF_UNIX", AF_UNIX);
    P("UABI_AF_INET", AF_INET);
    P("UABI_SOCK_STREAM", SOCK_STREAM);
    P("UABI_SOCK_DGRAM", SOCK_DGRAM);
    P("UABI_SOCK_NONBLOCK", SOCK_NONBLOCK);
    P("UABI_SOCK_CLOEXEC", SOCK_CLOEXEC);
    P("UABI_SCM_RIGHTS", SCM_RIGHTS);
    P("UABI_MSG_DONTWAIT", MSG_DONTWAIT);
    P("UABI_SOCKADDR_IN_SIZE", sizeof(struct sockaddr_in));
    P("UABI_MSGHDR_SIZE", sizeof(struct msghdr));
    P("UABI_CMSGHDR_SIZE", sizeof(struct cmsghdr));
    P("UABI_SOL_SOCKET", SOL_SOCKET);
    P("UABI_SO_REUSEADDR", SO_REUSEADDR);
    P("UABI_SO_ERROR", SO_ERROR);
    P("UABI_SO_RCVTIMEO", SO_RCVTIMEO);
    P("UABI_SO_SNDTIMEO", SO_SNDTIMEO);
    P("UABI_IPPROTO_TCP", IPPROTO_TCP);
    P("UABI_TCP_NODELAY", TCP_NODELAY);
    P("UABI_SHUT_RD", SHUT_RD);
    P("UABI_SHUT_WR", SHUT_WR);
    P("UABI_SHUT_RDWR", SHUT_RDWR);

    /* Linux clone(2) thread/process flags */
    P("CLONE_VM", CLONE_VM);
    P("CLONE_FS", CLONE_FS);
    P("CLONE_FILES", CLONE_FILES);
    P("CLONE_SIGHAND", CLONE_SIGHAND);
    P("CLONE_PIDFD", CLONE_PIDFD);
    P("CLONE_THREAD", CLONE_THREAD);
    P("CLONE_SETTLS", CLONE_SETTLS);
    P("CLONE_PARENT_SETTID", CLONE_PARENT_SETTID);
    P("CLONE_CHILD_CLEARTID", CLONE_CHILD_CLEARTID);
    P("CLONE_CHILD_SETTID", CLONE_CHILD_SETTID);
    P("UABI_PIDFD_NONBLOCK", O_NONBLOCK);
    P("UABI_CLONE_ARGS_SIZE_VER0", CLONE_ARGS_SIZE_VER0);

    /* UABI struct sizes */
    P("TIMESPEC_SIZE", sizeof(struct timespec));
    P("STAT_X86_64_SIZE", sizeof(struct stat));
    return 0;
}
"""

C_PROBE_GENERIC = r"""
#include <stdio.h>
#include <asm-generic/unistd.h>

#define P(name, val) printf("%s=%lld\n", name, (long long)(val))

int main(void) {
    /* Linux asm-generic syscall numbers (RISC-V 64 / AArch64) */
    P("SYS_GEN_FCNTL", __NR_fcntl);
    P("SYS_GEN_MKDIRAT", __NR_mkdirat);
    P("SYS_GEN_UNLINKAT", __NR_unlinkat);
    P("SYS_GEN_FACCESSAT", __NR_faccessat);
    P("SYS_GEN_WRITEV", __NR_writev);
    P("SYS_GEN_PPOLL", __NR_ppoll);
    P("SYS_GEN_NANOSLEEP", __NR_nanosleep);
    P("SYS_GEN_GETUID", __NR_getuid);
    P("SYS_GEN_GETEUID", __NR_geteuid);
    P("SYS_GEN_GETGID", __NR_getgid);
    P("SYS_GEN_GETEGID", __NR_getegid);
    P("SYS_GEN_GETSOCKNAME", __NR_getsockname);
    P("SYS_GEN_GETPEERNAME", __NR_getpeername);
    P("SYS_GEN_SETSOCKOPT", __NR_setsockopt);
    P("SYS_GEN_GETSOCKOPT", __NR_getsockopt);
    P("SYS_GEN_EPOLL_CTL", __NR_epoll_ctl);
    P("SYS_GEN_EPOLL_PWAIT", __NR_epoll_pwait);
    P("SYS_GEN_RENAMEAT2", __NR_renameat2);
    P("SYS_GEN_PREAD64", __NR_pread64);
    P("SYS_GEN_PWRITE64", __NR_pwrite64);
    P("SYS_GEN_SHUTDOWN", __NR_shutdown);
    P("SYS_GEN_UNSHARE", __NR_unshare);
    P("SYS_GEN_SOCKETPAIR", __NR_socketpair);
    P("SYS_GEN_SENDMSG", __NR_sendmsg);
    P("SYS_GEN_RECVMSG", __NR_recvmsg);
    P("SYS_GEN_ACCEPT4", __NR_accept4);
    P("SYS_GEN_SETNS", __NR_setns);
    P("SYS_GEN_PIDFD_SEND_SIGNAL", __NR_pidfd_send_signal);
    P("SYS_GEN_PIDFD_OPEN", __NR_pidfd_open);
    P("SYS_GEN_EVENTFD2", __NR_eventfd2);
    P("SYS_GEN_MEMFD_CREATE", __NR_memfd_create);
    P("SYS_GEN_SCHED_GETAFFINITY", __NR_sched_getaffinity);
    P("SYS_GEN_CLOCK_NANOSLEEP", __NR_clock_nanosleep);
    P("SYS_GEN_TIMERFD_CREATE", __NR_timerfd_create);
    P("SYS_GEN_TIMERFD_SETTIME", __NR_timerfd_settime);
    P("SYS_GEN_TIMERFD_GETTIME", __NR_timerfd_gettime);
    return 0;
}
"""


def main() -> int:
    with tempfile.TemporaryDirectory() as td:
        src = pathlib.Path(td) / "probe.c"
        exe = pathlib.Path(td) / "probe"
        src.write_text(C_PROBE, encoding="utf-8")
        subprocess.run(["clang", "-O2", str(src), "-o", str(exe)], check=True)
        out = subprocess.check_output([str(exe)], text=True)

        src_gen = pathlib.Path(td) / "probe_gen.c"
        exe_gen = pathlib.Path(td) / "probe_gen"
        src_gen.write_text(C_PROBE_GENERIC, encoding="utf-8")
        subprocess.run(["clang", "-O2", str(src_gen), "-o", str(exe_gen)], check=True)
        out += subprocess.check_output([str(exe_gen)], text=True)

    linux_vals: dict[str, int] = {}
    for line in out.splitlines():
        k, v = line.split("=", 1)
        linux_vals[k] = int(v)

    dew_vals: dict[str, tuple[int, str]] = {}
    dup_errors: list[str] = []
    for path in sorted(UABI_DIR.glob("*.dew")):
        rel = str(path.relative_to(ROOT))
        for line in path.read_text(encoding="utf-8").splitlines():
            m = CONST_RE.match(line)
            if m:
                name = m.group(1)
                raw_num = m.group(2).replace("_", "")
                if name in dew_vals:
                    dup_errors.append(f"DUPLICATE {name}: defined in both {dew_vals[name][1]} and {rel}")
                dew_vals[name] = (int(raw_num, 0), rel)

    checked = 0
    errors: list[str] = list(dup_errors)
    for name, expected in sorted(linux_vals.items()):
        if name not in dew_vals:
            errors.append(f"MISSING in kernel/00_uabi/: {name} (Linux={expected})")
            continue
        actual, rel = dew_vals[name]
        checked += 1
        if actual != expected:
            errors.append(f"MISMATCH {name} in {rel}: DewOS={actual} != Linux={expected}")

    if errors:
        print(f"check_uabi_parity: FAILED ({len(errors)} issue(s)):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(f"check_uabi_parity: OK ({checked}/{len(linux_vals)} Linux UABI constants/sizes verified against host headers)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
