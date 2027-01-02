/* Freestanding Linux ABI regression tests, also runnable as a static Linux
 * executable with -DHOST from a fresh temporary directory.
 * The two ABI columns give the x86-64 and asm-generic syscall numbers. */
typedef unsigned long u64, U;
typedef long i64;
#if defined(__x86_64__)
static inline i64 call(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
  i64 ret;
  register u64 r10 __asm__("r10") = a3;
  register u64 r8 __asm__("r8") = a4;
  register u64 r9 __asm__("r9") = a5;
  __asm__ volatile("syscall"
                   : "=a"(ret)
                   : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8),
                     "r"(r9)
                   : "rcx", "r11", "memory");
  return ret;
}
#elif defined(__riscv)
static inline i64 call(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
  register u64 x0 __asm__("a0") = a0;
  register u64 x1 __asm__("a1") = a1;
  register u64 x2 __asm__("a2") = a2;
  register u64 x3 __asm__("a3") = a3;
  register u64 x4 __asm__("a4") = a4;
  register u64 x5 __asm__("a5") = a5;
  register u64 x7 __asm__("a7") = nr;
  __asm__ volatile("ecall"
                   : "+r"(x0)
                   : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x7)
                   : "memory");
  return (i64)x0;
}
#elif defined(__aarch64__)
static inline i64 call(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
  register u64 x0 __asm__("x0") = a0;
  register u64 x1 __asm__("x1") = a1;
  register u64 x2 __asm__("x2") = a2;
  register u64 x3 __asm__("x3") = a3;
  register u64 x4 __asm__("x4") = a4;
  register u64 x5 __asm__("x5") = a5;
  register u64 x8 __asm__("x8") = nr;
  __asm__ volatile("svc #0"
                   : "+r"(x0)
                   : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                   : "memory");
  return (i64)x0;
}
#endif
#ifdef __x86_64__
#define ABI(x, g) x
#else
#define ABI(x, g) g
#endif
enum {
  NR_CLONE = ABI(56, 220),
  NR_CLONE3 = 435,
  NR_CLOCK_GETTIME = ABI(228, 113),
  NR_CLOCK_NANOSLEEP = ABI(230, 115),
  NR_NANOSLEEP = ABI(35, 101),
  NR_CLOSE = ABI(3, 57),
  NR_DUP = ABI(32, 23),
  NR_EPOLL_CREATE1 = ABI(291, 20),
  NR_EPOLL_CTL = ABI(233, 21),
  NR_EPOLL_PWAIT = ABI(281, 22),
  NR_EVENTFD2 = ABI(290, 19),
  NR_EXIT = ABI(60, 93),
  NR_EXIT_GROUP = ABI(231, 94),
  NR_FACCESSAT = ABI(269, 48),
  NR_FCNTL = ABI(72, 25),
  NR_FTRUNCATE = ABI(77, 46),
  NR_FSYNC = ABI(74, 82),
  NR_GETPID = ABI(39, 172),
  NR_LSEEK = ABI(8, 62),
  NR_MEMFD_CREATE = ABI(319, 279),
  NR_MKDIRAT = ABI(258, 34),
  NR_MMAP = ABI(9, 222),
  NR_MPROTECT = ABI(10, 226),
  NR_MUNMAP = ABI(11, 215),
  NR_OPENAT = ABI(257, 56),
  NR_PPOLL = ABI(271, 73),
  NR_PREAD64 = ABI(17, 67),
  NR_PWRITE64 = ABI(18, 68),
  NR_READ = ABI(0, 63),
  NR_RECVFROM = ABI(45, 207),
  NR_RECVMSG = ABI(47, 212),
  NR_SENDMSG = ABI(46, 211),
  NR_RENAMEAT = ABI(264, 38),
  NR_RENAMEAT2 = ABI(316, 276),
  NR_SHUTDOWN = ABI(48, 210),
  NR_SOCKETPAIR = ABI(53, 199),
  NR_SOCKET = ABI(41, 198),
  NR_BIND = ABI(49, 200),
  NR_LISTEN = ABI(50, 201),
  NR_CONNECT = ABI(42, 203),
  NR_ACCEPT = ABI(43, 202),
  NR_TIMERFD_CREATE = ABI(283, 85),
  NR_TIMERFD_SETTIME = ABI(286, 86),
  NR_UNLINKAT = ABI(263, 35),
  NR_WAIT4 = ABI(61, 260),
  NR_WRITE = ABI(1, 64),
};
enum {
  SIGCHLD = 17,
  CLONE_SETTLS = 0x80000,
  CLONE_PARENT_SETTID = 0x100000,
  CLONE_CHILD_SETTID = 0x1000000,
  O_NONBLOCK = 2048,
  RENAME_NOREPLACE = 1,
  MSG_PEEK = 2,
  MSG_CMSG_CLOEXEC = 0x40000000,
  MSG_NOSIGNAL = 0x4000,
  SHUT_WR = 1,
  PROT_NONE = 0,
  PROT_READ = 1,
  PROT_WRITE = 2,
  MAP_PRIVATE = 2,
  MAP_ANONYMOUS = 32,
  F_GETFD = 1,
  F_SETFD = 2,
  F_GETFL = 3,
  F_SETFL = 4,
  FD_CLOEXEC = 1,
};
// Keep short calls compact in the fixed-size init ELF.
__attribute__((noinline)) static long call3(U nr, U a, U b, U c) {
  return call(nr, a, b, c, 0, 0, 0);
}
#define S(n, a, b, c) call3(n, (long)(a), (long)(b), (long)(c))
#define close(fd) S(NR_CLOSE, fd, 0, 0)
#define write(fd, str, n) S(NR_WRITE, fd, str, n)
#define tell(fd) S(NR_LSEEK, fd, 0, 1)
#define open(p, fl) call(NR_OPENAT, -100, (long)p, fl, 0600, 0, 0)
#ifdef HOST
#define DIR "./"
#else
#define DIR "/mnt/ext2/"
#endif
static void emit(const char *s) {
  int n = 0;
  while (s[n])
    ++n;
  write(1, s, n);
}
static int failed;
__attribute__((noinline, cold)) static void fail(const char *label) {
  emit("FAIL ");
  emit(label);
  emit("\n");
  failed = 1;
}
#define CHECK(label, expr)                                                     \
  do {                                                                         \
    if (!(expr))                                                               \
      fail(label);                                                             \
  } while (0)
struct event {
  unsigned flags;
  U data;
}
#ifdef __x86_64__
__attribute__((packed))
#endif
;
static volatile int ctid;
static U tls_area[8] __attribute__((aligned(64)));
static U read_tls(void) {
  U actual;
#ifdef __x86_64__
  // The first word of each thread's TLS points to itself.
  __asm__ volatile("mov %%fs:0, %0" : "=r"(actual)::"memory");
#elif defined(__riscv)
  __asm__ volatile("mv %0,tp" : "=r"(actual));
#else
  __asm__ volatile("mrs %0,tpidr_el0" : "=r"(actual));
#endif
  return actual;
}

static void check_tls(int use_clone3) {
  U addr = (U)&tls_area[1 + use_clone3];
  U parent = (U)&tls_area[0];
#ifdef __x86_64__
  tls_area[0] = parent;
  tls_area[1 + use_clone3] = addr;
  CHECK("parent SET_FS", S(158, 0x1002, parent, 0) == 0);
#else
  // Both registers can hold tagged values, even across context switches.
  parent |= 0xab00000000000000UL;
  if (use_clone3)
    addr |= 0xcd00000000000000UL;
#ifdef __riscv
  __asm__ volatile("mv tp,%0" ::"r"(parent));
#else
  __asm__ volatile("msr tpidr_el0,%0" ::"r"(parent));
#endif
#endif
  long pid;
  if (use_clone3) {
    U args[8] = {
        CLONE_SETTLS | CLONE_CHILD_SETTID, 0, (U)&ctid, 0, SIGCHLD, 0, 0, addr};
    pid = S(NR_CLONE3, args, sizeof(args), 0);
  } else {
#ifdef __x86_64__
    pid = call(NR_CLONE, CLONE_SETTLS | SIGCHLD, 0, 0, 0, addr, 0);
#else
    pid = call(NR_CLONE, CLONE_SETTLS | SIGCHLD, 0, 0, addr, 0, 0);
#endif
  }
  if (!pid)
    S(NR_EXIT,
      read_tls() != addr || (use_clone3 && ctid != S(NR_GETPID, 0, 0, 0)), 0,
      0);
  int status = -1;
  long got = pid > 0 ? S(NR_WAIT4, pid, &status, 0) : -1;
  CHECK("parent TLS restored", read_tls() == parent && ctid == 0);
  if (use_clone3)
    CHECK("clone3 SETTLS", pid > 0 && got == pid && status == 0);
  else
    CHECK("clone SETTLS", pid > 0 && got == pid && status == 0);
}

static void check_child_tid(void) {
  volatile int ptid = 0;
  U flags = CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | SIGCHLD;
#if defined(__x86_64__)
  long pid = call(NR_CLONE, flags, 0, (long)&ptid, (long)&ctid, 0, 0);
#else
  long pid = call(NR_CLONE, flags, 0, (long)&ptid, 0, (long)&ctid, 0);
#endif
  if (!pid)
    S(NR_EXIT, ptid != 0 || ctid != S(NR_GETPID, 0, 0, 0), 0, 0);
  int status = -1;
  CHECK("child tid wait", pid > 0 && S(NR_WAIT4, pid, &status, 0) == pid);
  CHECK("child tid set", status == 0);
  CHECK("parent tid set", ptid == pid);
  CHECK("parent ctid untouched", ctid == 0);
}
#define CREATE (64 | 2)
#define TRUNCATE (512 | 2)
#define rename_file(p, q, flags)                                               \
  call(NR_RENAMEAT2, -100, (long)p, -100, (long)q, flags, 0)
#define pread_at(fd, buf, n, off) call(NR_PREAD64, fd, (long)buf, n, off, 0, 0)
static int has_byte(const char *p, char expected) {
  long fd = open(p, 0);
  char c = 0;
  if (fd < 0)
    return 0;
  long n = S(NR_READ, fd, &c, 1);
  return close(fd) == 0 && n == 1 && c == expected;
}
static void files(void) {
  // The fifth new file is the first allocation beyond block 15 on the small
  // image.
  char path[] = DIR "item0";
  for (int i = 0; i < 6; i++) {
    path[sizeof(path) - 2] = '0' + i;
    char c = 'A' + i;
    long fd = open(path, CREATE);
    CHECK("persist write", fd >= 0 && write(fd, &c, 1) == 1);
    CHECK("persist sync", S(NR_FSYNC, fd, 0, 0) == 0);
    CHECK("persist close", close(fd) == 0);
  }
  const char *p = DIR "data";
  CHECK("truncate missing", open(p, TRUNCATE) == -2);
  long f = open(p, CREATE);
  CHECK("writable", S(NR_FACCESSAT, -100, p, 2) == 0);
  char buf[4] = {0};
  CHECK("first write", f >= 0 && write(f, "AB", 2) == 2);
  CHECK("second write", write(f, "CD", 2) == 2 && tell(f) == 4);
  CHECK("contents", pread_at(f, buf, 4, 0) == 4 && buf[0] == 'A' &&
                        buf[1] == 'B' && buf[2] == 'C' && buf[3] == 'D');
  CHECK("separate opens", has_byte(p, 'A') && tell(f) == 4);
  // Block 12 is single-indirect on both supported block geometries.
  CHECK("indirect write", call(NR_PWRITE64, f, (long)"I", 1, 49152, 0, 0) == 1);
  close(f);
  f = open(p, TRUNCATE);
  CHECK("truncate", f >= 0 && S(NR_LSEEK, f, 0, 2) == 0);
  CHECK("extend", call(NR_PWRITE64, f, (long)"Z", 1, 1, 0, 0) == 1);
  CHECK("hole after truncate",
        pread_at(f, buf, 2, 0) == 2 && buf[0] == 0 && buf[1] == 'Z');
  close(f);
  p = DIR "same";
  f = open(p, CREATE);
  CHECK("self setup", write(f, "S", 1) == 1);
  close(f);
  CHECK("self rename",
        call(NR_RENAMEAT, -100, (long)p, -100, (long)p, 0, 0) == 0 &&
            has_byte(p, 'S'));
  p = DIR "source";
  const char *q = DIR "target";
  f = open(p, CREATE);
  long other = open(q, CREATE);
  CHECK("replace setup", write(f, "X", 1) == 1 && write(other, "Y", 1) == 1);
  CHECK("no replace", rename_file(p, q, RENAME_NOREPLACE) == -17);
  CHECK("invalid rename flags", rename_file(p, q, 8) == -22);
  CHECK("unchanged names", has_byte(p, 'X') && has_byte(q, 'Y'));
  close(f);
  close(other);
  p = DIR "replacement";
  q = DIR "replaced";
  f = open(p, CREATE);
  other = open(q, CREATE);
  CHECK("replace", write(f, "A", 1) == 1 && write(other, "B", 1) == 1 &&
                       rename_file(p, q, 0) == 0);
  CHECK("replacement visible", open(p, 0) == -2 && has_byte(q, 'A'));
  CHECK("displaced fd", pread_at(other, buf, 1, 0) == 1 && buf[0] == 'B');
  close(other);
  close(f);
  p = DIR "before";
  q = DIR "after";
  f = open(p, CREATE);
  CHECK("rename setup", write(f, "N", 1) == 1);
  CHECK("rename", call(NR_RENAMEAT, -100, (long)p, -100, (long)q, 0, 0) == 0);
  CHECK("live rename fd", pread_at(f, buf, 1, 0) == 1 && buf[0] == 'N');
  CHECK("rename paths", open(p, 0) == -2 && has_byte(q, 'N'));
  close(f);
  // A failed mkdir probes an existing inode without retaining it. A leaked
  // reference would prevent final reclamation and be visible to e2fsck.
  p = DIR "probe";
  f = open(p, CREATE);
  CHECK("mkdir collision", f >= 0 && close(f) == 0 &&
                               S(NR_MKDIRAT, -100, p, 0700) == -17 &&
                               S(NR_UNLINKAT, -100, p, 0) == 0);
  p = DIR "unlinked";
  f = open(p, CREATE);
  CHECK("unlink setup",
        write(f, "U", 1) == 1 && S(NR_UNLINKAT, -100, p, 0) == 0);
  CHECK("unlink name", open(p, 0) == -2);
  other = open(DIR "later", CREATE);
  CHECK("reallocate", write(other, "L", 1) == 1);
  CHECK("live unlink fd", pread_at(f, buf, 1, 0) == 1 && buf[0] == 'U');
  close(other);
  close(f);
  CHECK("unlink stays removed", open(p, 0) == -2);
}

static void stream_cleanup(void) {
  char path[] = DIR "dir00";
  if (S(NR_FACCESSAT, -100, path, 0) == -2)
    return; // Small image has only 32 inodes.
  for (int i = 0; i < 64; ++i) {
    path[sizeof(path) - 3] = '0' + i / 10;
    path[sizeof(path) - 2] = '0' + i % 10;
    long bad_fd = open(path, TRUNCATE);
    CHECK("truncate directory", bad_fd == -21);
    if (bad_fd >= 0)
      close(bad_fd);
  }
  CHECK("released slots", has_byte(DIR "same", 'S'));
  // Lookup accepts a longer relative path than creation of a single name.
  const char *nested =
      DIR "dir00/longnamelongnamelongnamelongnamelongnamelongnamelongname";
  long f = open(nested, TRUNCATE | CREATE);
  CHECK("nested truncate",
        f >= 0 && S(NR_LSEEK, f, 0, 2) == 0 && close(f) == 0);
  emit("stream cleanup exercised\n");
}

static void mappings_and_dup(void) {
  long f = S(NR_MEMFD_CREATE, "map", 0, 0);
  CHECK("memfd setup",
        f >= 0 && S(NR_FTRUNCATE, f, 4096, 0) == 0 && write(f, "AB", 2) == 2);
  long d = S(NR_DUP, f, 0, 0);
  CHECK("dup offset", d >= 0 && S(NR_LSEEK, d, 1, 0) == 1 && tell(f) == 1);
  long before = S(NR_FCNTL, f, F_GETFL, 0);
  CHECK("dup nonblock",
        before >= 0 && !(before & O_NONBLOCK) &&
            S(NR_FCNTL, d, F_SETFL, O_NONBLOCK) == 0 &&
            S(NR_FCNTL, f, F_GETFL, 0) == (before | O_NONBLOCK));
  CHECK("independent cloexec", S(NR_FCNTL, d, F_SETFD, FD_CLOEXEC) == 0 &&
                                   S(NR_FCNTL, d, F_GETFD, 0) == FD_CLOEXEC &&
                                   S(NR_FCNTL, f, F_GETFD, 0) == 0);
  long pid = S(NR_CLONE, SIGCHLD, 0, 0);
  if (!pid)
    S(NR_EXIT, S(NR_LSEEK, d, 0, 0) != 0, 0, 0);
  int status = -1;
  CHECK("fork offset", pid > 0 && S(NR_WAIT4, pid, &status, 0) == pid &&
                           status == 0 && tell(f) == 0 && tell(d) == 0);
  close(d);
  long m = call(NR_MMAP, 0, 4096, PROT_NONE, MAP_PRIVATE, f, 0);
  close(f);
  CHECK("PROT_NONE map", m > 0);
  if (m > 0) {
    CHECK("file after protect",
          S(NR_MPROTECT, m, 4096, 1) == 0 && *(volatile char *)m == 'A');
    S(NR_MUNMAP, m, 4096, 0);
  }
  f = S(NR_MEMFD_CREATE, "sink", 0, 0);
  m = call(NR_MMAP, 0, 8192, PROT_READ | PROT_WRITE,
           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  CHECK("byte map", m > 0);
  if (m > 0) {
    CHECK("unaligned start", S(NR_MPROTECT, m + 1, 1, PROT_READ) == -22 &&
                                 S(NR_MUNMAP, m + 1, 1, 0) == -22);
    CHECK("byte mprotect",
          S(NR_MPROTECT, m, 1, PROT_NONE) == 0 && write(f, m, 1) == -14 &&
              S(NR_MPROTECT, m, 1, PROT_READ) == 0 && write(f, m, 1) == 1);
    CHECK("byte munmap", S(NR_MUNMAP, m, 1, 0) == 0 && write(f, m, 1) == -14);
    *(volatile char *)(m + 4096) = 'X';
    CHECK("neighbor intact", *(volatile char *)(m + 4096) == 'X');
    S(NR_MUNMAP, m, 8192, 0);
  }
  close(f);
}

static long now_ns(void) {
  long t[2];
  CHECK("monotonic", S(NR_CLOCK_GETTIME, 1, t, 0) == 0);
  return t[0] * 1000000000 + t[1];
}

struct pollfd {
  int fd;
  short events, revents;
};

// Reinitialize the outputs for every wait and consume the one-shot timer.
// A spurious wakeup, stale revents or an unwritten count must fail the test.
static int timer_wait(int timer, long *timeout) {
  long ts[4] = {0, 0, 0, 20000000};
  struct pollfd pol = {timer, 1, 0};
  U count = 0;
  return S(NR_TIMERFD_SETTIME, timer, 0, ts) == 0 &&
         S(NR_PPOLL, &pol, 1, timeout) == 1 && pol.revents == 1 &&
         S(NR_READ, timer, &count, 8) == 8 && count == 1;
}

#define watch(e, f) call(NR_EPOLL_CTL, e, 1, f, (long)&in, 0, 0)
#define events(e) S(NR_EPOLL_PWAIT, e, &out, 1)
static void readiness(void) {
  struct event in = {1, 42}, out = {0, 0};
  long ep = S(NR_EPOLL_CREATE1, 0, 0, 0), ev = S(NR_EVENTFD2, 0, 0, 0);
  CHECK("add", ep >= 0 && ev >= 0 && watch(ep, ev) == 0);
  close(ev);
  long fresh = S(NR_EVENTFD2, 1, 0, 0);
  CHECK("reuse", fresh == ev && events(ep) == 0);
  in.data = 77;
  CHECK("new watch",
        watch(ep, fresh) == 0 && events(ep) == 1 && out.data == 77);
  close(fresh);
  // The registration survives closing its original number while an alias
  // retains the open description. A new watch can use the same number.
  ev = S(NR_EVENTFD2, 0, 0, 0);
  long alias = S(NR_DUP, ev, 0, 0);
  CHECK("alias setup", alias >= 0 && watch(ep, ev) == 0 && close(ev) == 0);
  fresh = S(NR_EVENTFD2, 0, 0, 0);
  in.data = 99;
  U one = 1;
  CHECK("parallel watch", fresh == ev && watch(ep, fresh) == 0);
  out.data = 0;
  CHECK("live alias",
        write(alias, &one, 8) == 8 && events(ep) == 1 && out.data == 77);
  CHECK("final close", close(alias) == 0 && events(ep) == 0);
  CHECK("new identity",
        write(fresh, &one, 8) == 8 && events(ep) == 1 && out.data == 99);
  close(ep);
  in.data = 77;
  ep = S(NR_EPOLL_CREATE1, 0, 0, 0);
  long child = S(NR_EPOLL_CREATE1, 0, 0, 0);
  long zero[2] = {0, 0};
  struct pollfd pol = {ep, 1, 0};
  CHECK("nested empty", watch(ep, child) == 0 && events(ep) == 0 &&
                            S(NR_PPOLL, &pol, 1, zero) == 0);
  in.data = 88;
  CHECK("nested ready", watch(child, fresh) == 0 && events(ep) == 1 &&
                            out.data == 77 && S(NR_PPOLL, &pol, 1, zero) == 1 &&
                            pol.revents == 1);
  CHECK("nested drained", S(NR_READ, fresh, &one, 8) == 8 && events(ep) == 0);
  close(ep);
  close(child);
  close(fresh);
  long timer = S(NR_TIMERFD_CREATE, 1, 2048, 0);
  long deadline[2] = {2, 0};
  pol.fd = timer;
  pol.revents = 0;
  long invalid[2] = {0, 1000000000}, brief[2] = {0, 3000000};
  CHECK("invalid ppoll", S(NR_PPOLL, &pol, 1, invalid) == -22);
  long start = now_ns();
  CHECK("timeout",
        S(NR_PPOLL, &pol, 1, brief) == 0 && pol.revents == 0 &&
            now_ns() - start >= 3000000);
  CHECK("finite ppoll", timer >= 0 && timer_wait(timer, deadline));
  CHECK("infinite timer wait", timer_wait(timer, 0));
  long target = now_ns() + 5000000;
  long absolute[2] = {target / 1000000000, target % 1000000000};
  CHECK("absolute sleep",
        S(NR_CLOCK_NANOSLEEP, 1, 1, absolute) == 0 && now_ns() >= target);
  // Advance the software clock ahead of hardware, then keep a peer runnable
  // throughout the timer wait. Both waits must use the same elapsed time.
  long nap[2] = {0, 500000000}, peer[2] = {0, 80000000};
  start = now_ns();
  CHECK("sleep elapsed",
        S(NR_NANOSLEEP, nap, 0, 0) == 0 && now_ns() - start >= nap[1]);
  long sibling = S(NR_CLONE, SIGCHLD, 0, 0);
  if (!sibling) {
    start = now_ns();
    long rc = S(NR_PPOLL, 0, 0, peer);
    S(NR_EXIT, rc != 0 || now_ns() - start < 80000000, 0, 0);
  }
  long limit[2] = {0, 50000000};
  CHECK("cooperative timer", timer_wait(timer, limit));
  int status = -1;
  CHECK("empty poll deadline",
        sibling > 0 && S(NR_WAIT4, sibling, &status, 0) == sibling && status == 0);
  close(timer);
  // The child is the only producer. A busy wait in the parent starves it.
  pol.fd = S(NR_EVENTFD2, 0, 2048, 0);
  long pid = S(NR_CLONE, SIGCHLD, 0, 0);
  one = 1;
  if (!pid) {
    // Exercise DewOS's register restore with bit 63 set on a zero-fd wait.
    long delay[2] = {0, 3000000};
    long rc = S(NR_PPOLL, ~0UL, 0, delay);
#ifdef HOST
    // Some Linux kernels check the address even for a zero-byte copy.
    // On those hosts require the same wait to succeed with a null pointer.
    if (rc == -14) {
      delay[0] = 0;
      delay[1] = 3000000;
      rc = S(NR_PPOLL, 0, 0, delay);
    }
#endif
    S(NR_EXIT, write(pol.fd, &one, 8) != 8 || rc != 0, 0, 0);
  }
  pol.revents = 0;
  U count = 0;
  deadline[0] = 2;
  deadline[1] = 0;
  CHECK("poll producer", pid > 0 && S(NR_PPOLL, &pol, 1, deadline) == 1 &&
                             pol.revents == 1 &&
                             S(NR_READ, pol.fd, &count, 8) == 8 && count == 1);
  status = -1;
  CHECK("ignored fds on restart",
        pid > 0 && S(NR_WAIT4, pid, &status, 0) == pid && status == 0);
  close(pol.fd);
}

// Passing a descriptor must retain its open description even while queued.
static void rights_and_shutdown(int *sv) {
  long fd = S(NR_MEMFD_CREATE, "rights", 0, 0);
  char byte = 'x';
  U iov[2] = {(U)&byte, 1};
  struct {
    U len;
    int level, type, fd, pad;
  } control = {20, 1, 1, fd, 0};
  U msg[7] = {0, 0, (U)iov, 1, (U)&control, sizeof(control), 0};
  CHECK("peek without rights",
        write(sv[0], "z", 1) == 1 && S(NR_RECVMSG, sv[1], msg, MSG_PEEK) == 1 &&
            byte == 'z' && msg[5] == 0 && S(NR_READ, sv[1], &byte, 1) == 1);
  msg[5] = sizeof(control);
  CHECK("send rights",
        write(fd, "AB", 2) == 2 && S(NR_SENDMSG, sv[0], msg, 0) == 1);
  CHECK("queued offset", S(NR_LSEEK, fd, 1, 0) == 1);
  CHECK("queued lifetime",
        close(fd) == 0 && S(NR_MEMFD_CREATE, "reuse", 0, 0) == fd);
  control.fd = -1;
  CHECK("peek rights",
        S(NR_RECVMSG, sv[1], msg, MSG_PEEK | MSG_CMSG_CLOEXEC) == 1 &&
            control.fd >= 0 && tell(control.fd) == 1 &&
            S(NR_FCNTL, control.fd, F_GETFD, 0) == FD_CLOEXEC);
  int peeked = control.fd;
  control.fd = -1;
  CHECK("receive rights", S(NR_RECVMSG, sv[1], msg, 0) == 1 && control.fd >= 0 &&
                              S(NR_FCNTL, control.fd, F_GETFD, 0) == 0);
  CHECK("shared rights", S(NR_READ, control.fd, &byte, 1) == 1 && byte == 'B' &&
                             tell(peeked) == 2 && tell(fd) == 0);
  close(peeked);
  close(control.fd);
  control.fd = fd;
  CHECK("half close",
        write(sv[0], "Q", 1) == 1 && S(NR_SHUTDOWN, sv[0], SHUT_WR, 0) == 0);
  CHECK("blocked send", S(NR_SENDMSG, sv[0], msg, MSG_NOSIGNAL) == -32);
  msg[3] = 0;
  CHECK("blocked rights", S(NR_SENDMSG, sv[0], msg, MSG_NOSIGNAL) == -32);
  close(fd);
}

static void sockets(void) {
  int sv[2];
  long pair = call(NR_SOCKETPAIR, 1, 1 | O_NONBLOCK, 0, (long)sv, 0, 0);
  CHECK("socketpair", pair == 0);
  if (pair)
    return;
  char c = 0;
  CHECK("peek setup", write(sv[0], "Z", 1) == 1);
  CHECK("peek",
        call(NR_RECVFROM, sv[1], (long)&c, 1, MSG_PEEK, 0, 0) == 1 && c == 'Z');
  c = 0;
  CHECK("peek preserves", S(NR_READ, sv[1], &c, 1) == 1 && c == 'Z');
  CHECK("empty before shutdown", S(NR_READ, sv[1], &c, 1) == -11);
  rights_and_shutdown(sv);
  CHECK("drain", S(NR_READ, sv[1], &c, 1) == 1 && c == 'Q');
  long zero[2] = {0, 0};
  struct {
    int fd;
    short events, revents;
  } pol = {sv[1], 1, 0};
  CHECK("EOF readable", S(NR_PPOLL, &pol, 1, zero) == 1 && (pol.revents & 1));
  CHECK("EOF", S(NR_READ, sv[1], &c, 1) == 0);
  CHECK("reverse channel",
        write(sv[1], "R", 1) == 1 && S(NR_READ, sv[0], &c, 1) == 1 && c == 'R');
  pol.events = 0;
  CHECK("mutual hangup", S(NR_SHUTDOWN, sv[1], SHUT_WR, 0) == 0 &&
                             S(NR_PPOLL, &pol, 1, zero) == 1 &&
                             (pol.revents & 16));
  close(sv[0]);
  CHECK("shutdown after close", S(NR_SHUTDOWN, sv[1], SHUT_WR, 0) == 0);
  close(sv[1]);
  CHECK("datagram pair",
        call(NR_SOCKETPAIR, 1, 2 | O_NONBLOCK, 0, (long)sv, 0, 0) == 0);
  CHECK("datagram peer", S(NR_SHUTDOWN, sv[0], SHUT_WR, 0) == 0 &&
                             S(NR_READ, sv[1], &c, 1) == -11);
  close(sv[0]);
  close(sv[1]);
}

static void pending_shutdown(void) {
  struct {
    unsigned short family;
    char path[6];
  } addr = {1, "local"};
  long listener = S(NR_SOCKET, 1, 1 | O_NONBLOCK, 0);
  long client = S(NR_SOCKET, 1, 1 | O_NONBLOCK, 0);
  CHECK("pending connection",
        S(NR_BIND, listener, &addr, sizeof(addr)) == 0 &&
            S(NR_LISTEN, listener, 1, 0) == 0 &&
            S(NR_CONNECT, client, &addr, sizeof(addr)) == 0);
  CHECK("pending shutdown", S(NR_SHUTDOWN, client, SHUT_WR, 0) == 0);
  long server = S(NR_ACCEPT, listener, 0, 0);
  char c;
  CHECK("accepted EOF", server >= 0 && S(NR_READ, server, &c, 1) == 0);
  close(server);
  close(client);
  close(listener);
}

void regressions(void) {
  files();
#ifdef __x86_64__
  long bad = call(NR_CLONE, CLONE_SETTLS | SIGCHLD, 0, 0, 0, ~0UL, 0);
  if (!bad)
    S(NR_EXIT, 1, 0, 0);
  if (bad > 0)
    S(NR_WAIT4, bad, 0, 0);
  CHECK("invalid FS base", bad == -1 || bad == -22);
#endif
  check_tls(0);
  check_tls(1);
  check_child_tid();
  mappings_and_dup();
  readiness();
  sockets();
  pending_shutdown();
  stream_cleanup();
  if (!failed)
    emit("syscall regressions passed\n");
  S(NR_EXIT_GROUP, failed, 0, 0);
  for (;;) {
  }
}
#if defined(__x86_64__)
__asm__(".globl _start\n"
        "_start:\n"
        "  and $-16, %rsp\n"
        "  call regressions\n"
        "1: jmp 1b\n");
#elif defined(__riscv)
__asm__(".globl _start\n"
        "_start:\n"
        "  andi sp, sp, -16\n"
        "  call regressions\n"
        "1: j 1b\n");
#elif defined(__aarch64__)
__asm__(".globl _start\n"
        "_start:\n"
        "  mov x0, sp\n"
        "  and x0, x0, #-16\n"
        "  mov sp, x0\n"
        "  bl regressions\n"
        "1: b 1b\n");
#endif
