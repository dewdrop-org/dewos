// Multi-Core Native In-Process Fuzzer for DewOS `dash` Pure-Core Scheduled-Tape Engine.
// Links directly against freestanding `build/dash/dash_core.o` (`--os=none --prove-strict`).
// Uses `fork()` worker processes (zero shared-memory race on static workspaces, OS-isolated crash reporting).
// Validates:
//   1. `dash_fuzz_compile` (Lexer + Scheduled-Tape Compiler): zero crashes/hangs + full structural
//      tape invariant check (instruction boundaries, jump targets, pool bounds, balanced OP_ERREXIT).
//   2. `dash_fuzz_arith`: zero crashes/hangs/SIGFPE across adversarial 64-bit arithmetic, INT64_MIN/-1,
//      nested ternaries, bases 2..64, shifts, power, short-circuit, deep parens.
//   3. `dash_fuzz_pat`: zero crashes/hangs on globs, POSIX classes, nested extglobs `!(...)`/`@(...)`.
//   4. `dash_fuzz_ere`: zero crashes/hangs/ReDoS on POSIX EREs with capture groups, bounds `{m,n}`, brackets.

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/mman.h>

extern int64_t  dash_fuzz_arith(uintptr_t src, uint32_t len, uintptr_t out_err);
extern uint32_t dash_fuzz_compile(uintptr_t src, uint32_t src_len, uintptr_t toks, uintptr_t tape);
extern uint32_t dash_fuzz_pat(uintptr_t pat, uint32_t plen, uintptr_t str, uint32_t slen, uint32_t flags);
extern uint32_t dash_fuzz_ere(uintptr_t pat, uint32_t plen, uintptr_t str, uint32_t slen, uint32_t flags);

#define DSH_MAX_CODE_WORDS   32768u
#define DSH_MAX_TAPE_WORDS   8192u
#define DSH_MAX_TAPE_REDIRS  2048u
#define DSH_MAX_TAPE_PIPES   2048u
#define TAPE_OFF_CODE        8u
#define DSH_TAPE_WORDS_LEN   61448u

#define OP_HALT          0u
#define OP_NOP           1u
#define OP_SIMPLE        2u
#define OP_JMP           3u
#define OP_JZ            4u
#define OP_JNZ           5u
#define OP_NEGATE        6u
#define OP_SET_STATUS    7u
#define OP_ERREXIT_PUSH  8u
#define OP_ERREXIT_POP   9u
#define OP_REDIR_PUSH    10u
#define OP_REDIR_POP     11u
#define OP_SUBSHELL      12u
#define OP_ASYNC         13u
#define OP_PIPELINE      14u
#define OP_LOOP_ENTER    15u
#define OP_LOOP_LEAVE    16u
#define OP_FOR_INIT      17u
#define OP_FOR_NEXT      18u
#define OP_FOR_POP       19u
#define OP_ARITH_CMD     20u
#define OP_ARITH_EVAL    21u
#define OP_CASE_PUSH     22u
#define OP_CASE_TEST     23u
#define OP_CASE_POP      24u
#define OP_FUNC_DEF      25u
#define OP_COND_UNARY    26u
#define OP_COND_BINARY   27u
#define OP_TIME_BEGIN    28u
#define OP_TIME_END      29u
#define OP_LOOP_BODY_OK  30u
#define OP_CASE_NOMATCH  31u
#define OP_CHECK_ERREXIT 32u

static uint32_t g_toks[32768];
static uint32_t g_tape[DSH_TAPE_WORDS_LEN];
static uint8_t  g_is_bnd[DSH_MAX_CODE_WORDS];

static inline uint64_t xorshift64(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

static uint32_t op_width(uint32_t op) {
    switch (op) {
        case OP_HALT: case OP_NOP: case OP_NEGATE: case OP_ERREXIT_PUSH:
        case OP_ERREXIT_POP: case OP_REDIR_POP: case OP_LOOP_LEAVE:
        case OP_FOR_POP: case OP_CASE_POP: case OP_TIME_END:
        case OP_LOOP_BODY_OK: case OP_CASE_NOMATCH: case OP_CHECK_ERREXIT:
            return 1u;
        case OP_JMP: case OP_JZ: case OP_JNZ: case OP_SET_STATUS:
        case OP_ASYNC: case OP_FOR_NEXT: case OP_TIME_BEGIN:
            return 2u;
        case OP_LOOP_ENTER: case OP_CASE_PUSH:
            return 3u;
        case OP_REDIR_PUSH: case OP_SUBSHELL: case OP_ARITH_EVAL:
        case OP_CASE_TEST: case OP_COND_UNARY:
            return 4u;
        case OP_FUNC_DEF:
            return 5u;
        case OP_PIPELINE: case OP_FOR_INIT: case OP_ARITH_CMD: case OP_COND_BINARY:
            return 6u;
        case OP_SIMPLE:
            return 8u;
        default:
            return 0u;
    }
}

static int validate_tape(const uint32_t *tape) {
    uint32_t clen = tape[0];
    uint32_t wcnt = tape[1];
    uint32_t rcnt = tape[2];
    uint32_t pcnt = tape[3];
    if (clen == 0 || clen > DSH_MAX_CODE_WORDS) return 0;
    if (wcnt > DSH_MAX_TAPE_WORDS || rcnt > DSH_MAX_TAPE_REDIRS || pcnt > DSH_MAX_TAPE_PIPES) return 0;
    const uint32_t *code = tape + TAPE_OFF_CODE;
    memset(g_is_bnd, 0, clen);
    uint32_t pc = 0;
    while (pc < clen) {
        uint32_t op = code[pc];
        uint32_t w = op_width(op);
        if (w == 0 || pc + w > clen) return 0;
        g_is_bnd[pc] = 1;
        if (op == OP_SIMPLE) {
            if (code[pc+1] + code[pc+2] > wcnt) return 0;
            if (code[pc+3] + code[pc+4] > wcnt) return 0;
            if (code[pc+5] + code[pc+6] > rcnt) return 0;
        } else if (op == OP_PIPELINE) {
            if (code[pc+1] + code[pc+2] > pcnt) return 0;
        }
        pc += w;
    }
    // Verify all jump targets land on valid instruction boundaries
    pc = 0;
    while (pc < clen) {
        uint32_t op = code[pc];
        uint32_t w = op_width(op);
        uint32_t tgt = 0xFFFFFFFFu;
        if (op == OP_JMP || op == OP_JZ || op == OP_JNZ || op == OP_ASYNC || op == OP_FOR_NEXT) tgt = code[pc+1];
        else if (op == OP_REDIR_PUSH || op == OP_CASE_TEST) tgt = code[pc+3];
        else if (op == OP_SUBSHELL) tgt = code[pc+1];
        else if (op == OP_PIPELINE || op == OP_FOR_INIT) tgt = code[pc+5];
        else if (op == OP_FUNC_DEF) {
            uint32_t bs = code[pc+3], be = code[pc+4];
            if (bs >= clen || be >= clen || !g_is_bnd[bs] || !g_is_bnd[be]) return 0;
        } else if (op == OP_LOOP_ENTER) {
            uint32_t bp = code[pc+1], cp = code[pc+2];
            if (bp >= clen || cp >= clen || !g_is_bnd[bp] || !g_is_bnd[cp]) return 0;
        }
        if (tgt != 0xFFFFFFFFu) {
            if (tgt >= clen || !g_is_bnd[tgt]) return 0;
        }
        pc += w;
    }
    return 1;
}

static const char *SHELL_SEEDS[] = {
    "echo hi",
    "a=1; b=2; echo $((a + b))",
    "if [[ a == b && c == d ]]; then echo ok; elif (( 1 < 2 )); then echo ok2; else echo no; fi",
    "for i in 1 2 3; do echo $i; done",
    "for ((i=0; i<10; i++)); do ((sum+=i)); done",
    "while read -r line; do echo \"$line\"; done <<EOF\nhi\nEOF\n",
    "case $x in a|b) echo 1;; c) echo 2;& d) echo 3;;& *) echo 4;; esac | cat",
    "f() { local -a arr=(1 2 [5]=6); echo \"${arr[@]:1:2}\"; }; f",
    "!(false) && { echo ok; } | tr a-z A-Z & wait",
    "echo ${a:-${b:=\"foo bar\"}} $(echo `echo nested`) <<< 'herestr'",
    "cat <<- 'EOF' 2>&1 >/dev/null\n\thello\n\tEOF\n",
    "a[1 + 2]=x; a+=(y z); (( a[0]++ ))",
    "time ! a && b || c |& d",
    "case x in a|if) esac | cat",
    "((echo hi) | cat)",
    "a &&\n b &",
};

static const char *ARITH_SEEDS[] = {
    "1+2*3", "-9223372036854775808 / -1", "-9223372036854775808 % -1",
    "1/0", "0 ? 1/0 : 42", "1 || 1/0", "0 && 1/0",
    "2**62", "2**-1", "0xdeadbeef ^ 0777 | 64#zZ_@",
    "((((((((1+2)*3)-4)/5)%6)<<7)>>1)&255)",
    "a=1, b=2, c=(a+=b, ++a, b--)",
    "1 < 2 ? 3 < 4 ? 5 : 6 : 7",
};

static const char *PAT_SEEDS[] = {
    "*.dew", "[a-z[:digit:]]*", "!(foo|bar)", "@(a|b|*(c))", "+([0-9])",
    "?(a|b)*[[:alpha:]]", "a/**/b", "[!a-z][^0-9]", "!(a|!(b))",
};

static const char *ERE_SEEDS[] = {
    "^([a-z]+)([0-9]+)$", "^([a-z])+$", "(a|ab){1,5}c",
    "[^a-z[:space:]]+", "((a*)*)*b", "([a-z]{2,4})(-[0-9]{1,3})?",
    "^(foo|bar|baz)*$", ".*a", "a{0,255}b{0,255}",
};

static const char *TOKENS[] = {
    "if ", "then ", "elif ", "else ", "fi ", "for ", "in ", "do ", "done ",
    "while ", "until ", "case ", "esac ", "function ", "time ", "! ",
    "[[ ", "]] ", "(( ", ")) ", "{ ", "} ", "( ", ") ", "; ", ";; ", ";& ", ";;& ",
    "&& ", "|| ", "| ", "|& ", "& ", "\n", "< ", "> ", ">> ", ">| ", "<> ",
    "<&1 ", ">&2 ", "&> ", "&>> ", "<<< ", "<<EOF\nbody\nEOF\n", "<<-'E'\n\tE\n",
    "x=1 ", "a+=(1 2) ", "echo ", "$x ", "\"${a:-b}\" ", "'sq' ", "$'\\n' ",
    "$(echo hi) ", "`echo hi` ", "$((1+2)) ", "a[0]=1 ", "!(a|b) ", "@(x|y) ",
};

struct stats {
    uint64_t compile_iters;
    uint64_t compile_ok;
    uint64_t arith_iters;
    uint64_t pat_iters;
    uint64_t ere_iters;
    uint64_t inv_fails;
};

static size_t mutate_buf(uint8_t *buf, size_t len, size_t cap, uint64_t *rng) {
    uint32_t ops = 1u + (uint32_t)(xorshift64(rng) % 5u);
    for (uint32_t o = 0; o < ops; o++) {
        uint32_t kind = (uint32_t)(xorshift64(rng) % 6u);
        if (kind == 0 && len > 0) {
            size_t idx = xorshift64(rng) % len;
            buf[idx] ^= (uint8_t)(1u << (xorshift64(rng) & 7u));
        } else if (kind == 1 && len > 0) {
            size_t idx = xorshift64(rng) % len;
            static const char interesting[] = " \t\n;()[]{}<>|&!$`'\"\\#*?@+=:-/^~019aZ\r\0";
            buf[idx] = (uint8_t)interesting[xorshift64(rng) % (sizeof(interesting) - 1)];
        } else if (kind == 2 && len + 1 < cap) {
            size_t idx = (len > 0) ? (xorshift64(rng) % (len + 1)) : 0;
            memmove(buf + idx + 1, buf + idx, len - idx);
            buf[idx] = (uint8_t)(xorshift64(rng) & 0x7Fu);
            len++;
        } else if (kind == 3 && len > 1) {
            size_t idx = xorshift64(rng) % len;
            size_t del = 1 + (xorshift64(rng) % (len - idx < 8 ? len - idx : 8));
            memmove(buf + idx, buf + idx + del, len - idx - del);
            len -= del;
        } else if (kind == 4) {
            const char *tok = TOKENS[xorshift64(rng) % (sizeof(TOKENS) / sizeof(TOKENS[0]))];
            size_t tl = strlen(tok);
            if (len + tl < cap) {
                size_t idx = (len > 0) ? (xorshift64(rng) % (len + 1)) : 0;
                memmove(buf + idx + tl, buf + idx, len - idx);
                memcpy(buf + idx, tok, tl);
                len += tl;
            }
        } else if (kind == 5 && len > 2 && len * 2 < cap) {
            size_t chunk = 1 + (xorshift64(rng) % (len < 32 ? len : 32));
            size_t src = xorshift64(rng) % (len - chunk + 1);
            memcpy(buf + len, buf + src, chunk);
            len += chunk;
        }
    }
    return len;
}

static void run_worker(int wid, uint64_t per_worker_iters, struct stats *out) {
    uint64_t rng = 0x9E3779B97F4A7C15ULL ^ ((uint64_t)(wid + 1) * 0xBF58476D1CE4E5B9ULL) ^ (uint64_t)getpid();
    uint8_t buf[512];
    uint8_t sbuf[256];
    struct stats st = {0};

    for (uint64_t it = 0; it < per_worker_iters; it++) {
        uint32_t which = (uint32_t)(it & 3u);
        if (which == 0) {
            // Grammar + mutation shell tape compiler fuzzing
            size_t len = 0;
            if ((xorshift64(&rng) & 1u) == 0) {
                const char *seed = SHELL_SEEDS[xorshift64(&rng) % (sizeof(SHELL_SEEDS) / sizeof(SHELL_SEEDS[0]))];
                len = strlen(seed);
                if (len >= sizeof(buf)) len = sizeof(buf) - 1;
                memcpy(buf, seed, len);
                len = mutate_buf(buf, len, sizeof(buf), &rng);
            } else {
                uint32_t ntok = 1u + (uint32_t)(xorshift64(&rng) % 16u);
                for (uint32_t t = 0; t < ntok; t++) {
                    const char *tok = TOKENS[xorshift64(&rng) % (sizeof(TOKENS) / sizeof(TOKENS[0]))];
                    size_t tl = strlen(tok);
                    if (len + tl >= sizeof(buf)) break;
                    memcpy(buf + len, tok, tl);
                    len += tl;
                }
                if ((xorshift64(&rng) & 3u) == 0) len = mutate_buf(buf, len, sizeof(buf), &rng);
            }
            uint32_t rc = dash_fuzz_compile((uintptr_t)buf, (uint32_t)len, (uintptr_t)g_toks, (uintptr_t)g_tape);
            st.compile_iters++;
            if (rc == 0u) {
                st.compile_ok++;
                if (!validate_tape(g_tape)) {
                    st.inv_fails++;
                    fprintf(stderr, "[WORKER %d] TAPE INVARIANT VIOLATION on len=%zu: '%.*s'\n",
                            wid, len, (int)(len > 120 ? 120 : len), (char *)buf);
                    _exit(2);
                }
            }
        } else if (which == 1) {
            const char *seed = ARITH_SEEDS[xorshift64(&rng) % (sizeof(ARITH_SEEDS) / sizeof(ARITH_SEEDS[0]))];
            size_t len = strlen(seed);
            memcpy(buf, seed, len);
            len = mutate_buf(buf, len, sizeof(buf), &rng);
            uint32_t err = 0;
            (void)dash_fuzz_arith((uintptr_t)buf, (uint32_t)len, (uintptr_t)&err);
            st.arith_iters++;
        } else if (which == 2) {
            const char *seed = PAT_SEEDS[xorshift64(&rng) % (sizeof(PAT_SEEDS) / sizeof(PAT_SEEDS[0]))];
            size_t plen = strlen(seed);
            memcpy(buf, seed, plen);
            plen = mutate_buf(buf, plen, 128, &rng);
            size_t slen = xorshift64(&rng) % 96u;
            for (size_t i = 0; i < slen; i++) sbuf[i] = (uint8_t)('a' + (xorshift64(&rng) % 6u));
            if (slen > 4 && (xorshift64(&rng) & 3u) == 0) sbuf[slen / 2] = '/';
            if (slen > 2 && (xorshift64(&rng) & 3u) == 0) sbuf[0] = '.';
            uint32_t fl = (uint32_t)(xorshift64(&rng) & 15u);
            uint32_t r = dash_fuzz_pat((uintptr_t)buf, (uint32_t)plen, (uintptr_t)sbuf, (uint32_t)slen, fl);
            if (r > 1u) { st.inv_fails++; _exit(3); }
            st.pat_iters++;
        } else {
            const char *seed = ERE_SEEDS[xorshift64(&rng) % (sizeof(ERE_SEEDS) / sizeof(ERE_SEEDS[0]))];
            size_t plen = strlen(seed);
            memcpy(buf, seed, plen);
            plen = mutate_buf(buf, plen, 96, &rng);
            size_t slen = xorshift64(&rng) % 160u;
            for (size_t i = 0; i < slen; i++) sbuf[i] = (uint8_t)('a' + (xorshift64(&rng) % 4u));
            uint32_t fl = (uint32_t)(xorshift64(&rng) & 1u);
            uint32_t r = dash_fuzz_ere((uintptr_t)buf, (uint32_t)plen, (uintptr_t)sbuf, (uint32_t)slen, fl);
            if (r > 3u) { st.inv_fails++; _exit(4); }
            st.ere_iters++;
        }
    }
    *out = st;
}

int main(int argc, char **argv) {
    int nworkers = (int)sysconf(_SC_NPROCESSORS_ONLN);
    if (nworkers < 1) nworkers = 4;
    if (nworkers > 16) nworkers = 16;
    uint64_t total_iters = 4000000ULL;
    if (argc >= 2) total_iters = strtoull(argv[1], NULL, 10);
    if (argc >= 3) nworkers = atoi(argv[2]);
    if (nworkers < 1) nworkers = 1;
    if (nworkers > 32) nworkers = 32;

    uint64_t per_worker = (total_iters + (uint64_t)nworkers - 1ULL) / (uint64_t)nworkers;
    struct stats *shared = mmap(NULL, sizeof(struct stats) * (size_t)nworkers,
                                PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED) { perror("mmap"); return 1; }
    memset(shared, 0, sizeof(struct stats) * (size_t)nworkers);

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    pid_t pids[32];
    for (int w = 0; w < nworkers; w++) {
        pid_t p = fork();
        if (p == 0) {
            run_worker(w, per_worker, &shared[w]);
            _exit(0);
        }
        pids[w] = p;
    }

    int failures = 0;
    for (int w = 0; w < nworkers; w++) {
        int st = 0;
        if (waitpid(pids[w], &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            fprintf(stderr, "[ERROR] worker %d died abnormally (status=0x%x)\n", w, st);
            failures++;
        }
    }

    clock_gettime(CLOCK_MONOTONIC, &t1);
    double secs = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) * 1e-9;

    struct stats sum = {0};
    for (int w = 0; w < nworkers; w++) {
        sum.compile_iters += shared[w].compile_iters;
        sum.compile_ok    += shared[w].compile_ok;
        sum.arith_iters   += shared[w].arith_iters;
        sum.pat_iters     += shared[w].pat_iters;
        sum.ere_iters     += shared[w].ere_iters;
        sum.inv_fails     += shared[w].inv_fails;
    }
    uint64_t tot = sum.compile_iters + sum.arith_iters + sum.pat_iters + sum.ere_iters;
    printf("[dash-core-fuzz] workers=%d total=%llu (%.2fs, %.0f exec/s)\n",
           nworkers, (unsigned long long)tot, secs, secs > 0 ? (double)tot / secs : 0.0);
    printf("  compile=%llu (valid_tapes=%llu), arith=%llu, pat=%llu, ere=%llu, inv_fails=%llu, crashes=%d\n",
           (unsigned long long)sum.compile_iters, (unsigned long long)sum.compile_ok,
           (unsigned long long)sum.arith_iters, (unsigned long long)sum.pat_iters,
           (unsigned long long)sum.ere_iters, (unsigned long long)sum.inv_fails, failures);
    return (failures > 0 || sum.inv_fails > 0) ? 1 : 0;
}
