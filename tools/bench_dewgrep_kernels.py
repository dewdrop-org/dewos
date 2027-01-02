#!/usr/bin/env python3
"""In-memory L2-hot & DRAM microbenchmark: DewGrep AVX2+SWAR kernels vs Clang -O3 -march=x86-64-v3."""

from __future__ import annotations

import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent

C_HARNESS = r"""
#include <immintrin.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

extern size_t dw_dg_memchr_avx2(size_t ptr, size_t end, uint8_t needle);
extern uint64_t dw_dg_count_byte_avx2(size_t ptr, size_t end, uint8_t needle);
extern size_t dw_dg_memmem_avx2(size_t ptr, size_t end, size_t needle, size_t nlen, size_t r0, size_t r1);
extern size_t dw_dg_memmem_ci_avx2(size_t ptr, size_t end, size_t needle_lo, size_t nlen, size_t r0, size_t r1);
extern size_t dw_dg_memchr3_pair_avx2(size_t ptr, size_t end, uint64_t pair_pack);

static inline uint64_t swar_eq(uint64_t w, uint64_t s) {
    uint64_t x = w ^ s;
    return (x - 0x0101010101010101ULL) & ~x & 0x8080808080808080ULL;
}

__attribute__((noinline))
static size_t c_memchr_avx2_swar(const uint8_t *p, const uint8_t *end, uint8_t needle) {
    __m256i vn = _mm256_set1_epi8((char)needle);
    uint64_t sn = (uint64_t)needle * 0x0101010101010101ULL;
    size_t rem = (size_t)(end - p);
    while (rem >= 144) {
        __m256i c0 = _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(p)), vn);
        __m256i c1 = _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(p + 32)), vn);
        __m256i c2 = _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(p + 64)), vn);
        __m256i c3 = _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(p + 96)), vn);
        uint64_t w0, w1;
        memcpy(&w0, p + 128, 8);
        memcpy(&w1, p + 136, 8);
        uint64_t s0 = swar_eq(w0, sn);
        uint64_t s1 = swar_eq(w1, sn);
        uint32_t any_v = (uint32_t)_mm256_movemask_epi8(_mm256_or_si256(_mm256_or_si256(c0, c1), _mm256_or_si256(c2, c3)));
        if (__builtin_expect((any_v | s0 | s1) != 0, 0)) {
            if (any_v) {
                uint32_t m0 = (uint32_t)_mm256_movemask_epi8(c0);
                if (m0) return (size_t)(p + __builtin_ctz(m0));
                uint32_t m1 = (uint32_t)_mm256_movemask_epi8(c1);
                if (m1) return (size_t)(p + 32 + __builtin_ctz(m1));
                uint32_t m2 = (uint32_t)_mm256_movemask_epi8(c2);
                if (m2) return (size_t)(p + 64 + __builtin_ctz(m2));
                uint32_t m3 = (uint32_t)_mm256_movemask_epi8(c3);
                if (m3) return (size_t)(p + 96 + __builtin_ctz(m3));
            }
            if (s0) return (size_t)(p + 128 + (__builtin_ctzll(s0) >> 3));
            return (size_t)(p + 136 + (__builtin_ctzll(s1) >> 3));
        }
        p += 144;
        rem -= 144;
    }
    return (size_t)end;
}

__attribute__((noinline))
static uint64_t c_count_byte_avx2_swar(const uint8_t *p, const uint8_t *end, uint8_t needle) {
    __m256i vn = _mm256_set1_epi8((char)needle);
    uint64_t sn = (uint64_t)needle * 0x0101010101010101ULL;
    size_t rem = (size_t)(end - p);
    uint64_t total = 0;
    while (rem >= 8640) {
        __m256i acc = _mm256_setzero_si256();
        uint64_t swar_acc = 0;
        for (uint32_t b = 60; b > 0; b--) {
            __m256i c0 = _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(p)), vn);
            __m256i c1 = _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(p + 32)), vn);
            __m256i c2 = _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(p + 64)), vn);
            __m256i c3 = _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(p + 96)), vn);
            acc = _mm256_sub_epi8(acc, _mm256_add_epi8(_mm256_add_epi8(c0, c1), _mm256_add_epi8(c2, c3)));
            uint64_t w0, w1;
            memcpy(&w0, p + 128, 8);
            memcpy(&w1, p + 136, 8);
            uint64_t s0 = swar_eq(w0, sn);
            uint64_t s1 = swar_eq(w1, sn);
            swar_acc += (uint64_t)__builtin_popcountll(s0 | (s1 >> 1));
            p += 144;
        }
        __m256i sad = _mm256_sad_epu8(acc, _mm256_setzero_si256());
        total += (uint64_t)_mm256_extract_epi64(sad, 0) + (uint64_t)_mm256_extract_epi64(sad, 1)
               + (uint64_t)_mm256_extract_epi64(sad, 2) + (uint64_t)_mm256_extract_epi64(sad, 3)
               + swar_acc;
        rem -= 8640;
    }
    return total;
}

__attribute__((noinline))
static size_t c_memmem_avx2_swar(const uint8_t *p, const uint8_t *end, const uint8_t *needle, size_t nlen, size_t r0, size_t r1) {
    __m256i v0 = _mm256_set1_epi8((char)needle[r0]);
    __m256i v1 = _mm256_set1_epi8((char)needle[r1]);
    uint64_t s0 = (uint64_t)needle[r0] * 0x0101010101010101ULL;
    uint64_t s1 = (uint64_t)needle[r1] * 0x0101010101010101ULL;
    size_t rem = (size_t)(end - p) - nlen + 1;
    while (rem >= 136) {
        const uint8_t *p0 = p + r0, *p1 = p + r1;
        __m256i m0 = _mm256_and_si256(_mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(p0)), v0),
                                      _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(p1)), v1));
        __m256i m1 = _mm256_and_si256(_mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(p0 + 32)), v0),
                                      _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(p1 + 32)), v1));
        __m256i m2 = _mm256_and_si256(_mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(p0 + 64)), v0),
                                      _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(p1 + 64)), v1));
        __m256i m3 = _mm256_and_si256(_mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(p0 + 96)), v0),
                                      _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(p1 + 96)), v1));
        uint64_t w0, w1;
        memcpy(&w0, p0 + 128, 8);
        memcpy(&w1, p1 + 128, 8);
        uint64_t sm = swar_eq(w0, s0) & swar_eq(w1, s1);
        uint32_t any_v = (uint32_t)_mm256_movemask_epi8(_mm256_or_si256(_mm256_or_si256(m0, m1), _mm256_or_si256(m2, m3)));
        if (__builtin_expect((any_v | sm) != 0, 0)) return (size_t)p;
        p += 136;
        rem -= 136;
    }
    return (size_t)end;
}

__attribute__((noinline))
static size_t c_memmem_ci_avx2_swar(const uint8_t *p, const uint8_t *end, const uint8_t *needle_lo, size_t nlen, size_t r0, size_t r1) {
    uint8_t b0 = needle_lo[r0], b1 = needle_lo[r1];
    uint8_t m0b = (b0 >= 'a' && b0 <= 'z') ? 0x20 : 0;
    uint8_t m1b = (b1 >= 'a' && b1 <= 'z') ? 0x20 : 0;
    __m256i v0 = _mm256_set1_epi8((char)b0), v1 = _mm256_set1_epi8((char)b1);
    __m256i vm0 = _mm256_set1_epi8((char)m0b), vm1 = _mm256_set1_epi8((char)m1b);
    uint64_t s0 = (uint64_t)b0 * 0x0101010101010101ULL, s1 = (uint64_t)b1 * 0x0101010101010101ULL;
    uint64_t sm0 = (uint64_t)m0b * 0x0101010101010101ULL, sm1 = (uint64_t)m1b * 0x0101010101010101ULL;
    size_t rem = (size_t)(end - p) - nlen + 1;
    while (rem >= 136) {
        const uint8_t *p0 = p + r0, *p1 = p + r1;
        __m256i m0 = _mm256_and_si256(
            _mm256_cmpeq_epi8(_mm256_or_si256(_mm256_loadu_si256((const __m256i *)(p0)), vm0), v0),
            _mm256_cmpeq_epi8(_mm256_or_si256(_mm256_loadu_si256((const __m256i *)(p1)), vm1), v1));
        __m256i m1 = _mm256_and_si256(
            _mm256_cmpeq_epi8(_mm256_or_si256(_mm256_loadu_si256((const __m256i *)(p0 + 32)), vm0), v0),
            _mm256_cmpeq_epi8(_mm256_or_si256(_mm256_loadu_si256((const __m256i *)(p1 + 32)), vm1), v1));
        __m256i m2 = _mm256_and_si256(
            _mm256_cmpeq_epi8(_mm256_or_si256(_mm256_loadu_si256((const __m256i *)(p0 + 64)), vm0), v0),
            _mm256_cmpeq_epi8(_mm256_or_si256(_mm256_loadu_si256((const __m256i *)(p1 + 64)), vm1), v1));
        __m256i m3 = _mm256_and_si256(
            _mm256_cmpeq_epi8(_mm256_or_si256(_mm256_loadu_si256((const __m256i *)(p0 + 96)), vm0), v0),
            _mm256_cmpeq_epi8(_mm256_or_si256(_mm256_loadu_si256((const __m256i *)(p1 + 96)), vm1), v1));
        uint64_t w0, w1;
        memcpy(&w0, p0 + 128, 8);
        memcpy(&w1, p1 + 128, 8);
        uint64_t sm = swar_eq(w0 | sm0, s0) & swar_eq(w1 | sm1, s1);
        uint32_t any_v = (uint32_t)_mm256_movemask_epi8(_mm256_or_si256(_mm256_or_si256(m0, m1), _mm256_or_si256(m2, m3)));
        if (__builtin_expect((any_v | sm) != 0, 0)) return (size_t)p;
        p += 136;
        rem -= 136;
    }
    return (size_t)end;
}

__attribute__((noinline))
static size_t c_memchr3_pair_avx2_swar(const uint8_t *p, const uint8_t *end, uint64_t pack) {
    uint8_t a0 = (uint8_t)pack, b0 = (uint8_t)(pack >> 8);
    uint8_t a1 = (uint8_t)(pack >> 16), b1 = (uint8_t)(pack >> 24);
    uint8_t a2 = (uint8_t)(pack >> 32), b2 = (uint8_t)(pack >> 40);
    __m256i va0 = _mm256_set1_epi8((char)a0), vb0 = _mm256_set1_epi8((char)b0);
    __m256i va1 = _mm256_set1_epi8((char)a1), vb1 = _mm256_set1_epi8((char)b1);
    __m256i va2 = _mm256_set1_epi8((char)a2), vb2 = _mm256_set1_epi8((char)b2);
    uint64_t sa0 = (uint64_t)a0 * 0x0101010101010101ULL, sb0 = (uint64_t)b0 * 0x0101010101010101ULL;
    uint64_t sa1 = (uint64_t)a1 * 0x0101010101010101ULL, sb1 = (uint64_t)b1 * 0x0101010101010101ULL;
    uint64_t sa2 = (uint64_t)a2 * 0x0101010101010101ULL, sb2 = (uint64_t)b2 * 0x0101010101010101ULL;
    size_t rem = (size_t)(end - p) - 1;
    while (rem >= 64) {
        __m256i x0 = _mm256_loadu_si256((const __m256i *)(p));
        __m256i y0 = _mm256_loadu_si256((const __m256i *)(p + 1));
        __m256i c0 = _mm256_or_si256(
            _mm256_or_si256(_mm256_and_si256(_mm256_cmpeq_epi8(x0, va0), _mm256_cmpeq_epi8(y0, vb0)),
                            _mm256_and_si256(_mm256_cmpeq_epi8(x0, va1), _mm256_cmpeq_epi8(y0, vb1))),
            _mm256_and_si256(_mm256_cmpeq_epi8(x0, va2), _mm256_cmpeq_epi8(y0, vb2)));
        __m256i x1 = _mm256_loadu_si256((const __m256i *)(p + 32));
        __m256i y1 = _mm256_loadu_si256((const __m256i *)(p + 33));
        __m256i c1 = _mm256_or_si256(
            _mm256_or_si256(_mm256_and_si256(_mm256_cmpeq_epi8(x1, va0), _mm256_cmpeq_epi8(y1, vb0)),
                            _mm256_and_si256(_mm256_cmpeq_epi8(x1, va1), _mm256_cmpeq_epi8(y1, vb1))),
            _mm256_and_si256(_mm256_cmpeq_epi8(x1, va2), _mm256_cmpeq_epi8(y1, vb2)));
        if (__builtin_expect(_mm256_movemask_epi8(_mm256_or_si256(c0, c1)) != 0, 0)) return (size_t)p;
        p += 64;
        rem -= 64;
    }
    return (size_t)end;
}

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void run_pair(const char *name, size_t sz, int iters,
                     uint64_t (*fn_dew)(const uint8_t*, size_t),
                     uint64_t (*fn_c)(const uint8_t*, size_t),
                     const uint8_t *buf) {
    volatile uint64_t sink = 0;
    double best_d = 1e9, best_c = 1e9;
    for (int r = 0; r < 5; r++) {
        double t0 = now_s();
        for (int i = 0; i < iters; i++) sink ^= fn_dew(buf, sz);
        double dt = now_s() - t0;
        if (dt < best_d) best_d = dt;

        t0 = now_s();
        for (int i = 0; i < iters; i++) sink ^= fn_c(buf, sz);
        dt = now_s() - t0;
        if (dt < best_c) best_c = dt;
    }
    double bytes = (double)sz * (double)iters;
    printf("%-30s | Dew: %6.2f GB/s (%5.2f ms) | Clang: %6.2f GB/s (%5.2f ms) | Dew/C: %.2fx\n",
           name, bytes / 1e9 / best_d, best_d * 1e3, bytes / 1e9 / best_c, best_c * 1e3, best_d / best_c);
}

static const char *NEEDLE = "DefinitelyNotInThisCorpus999";
static const char *NEEDLE_LO = "definitelynotinthiscorpus999";
static const uint64_t PACK3 = (uint64_t)'z' | ((uint64_t)'i' << 8) |
                              ((uint64_t)'q' << 16) | ((uint64_t)'u' << 24) |
                              ((uint64_t)'x' << 32) | ((uint64_t)'e' << 40);

static uint64_t w_d_memchr(const uint8_t *b, size_t s) { return dw_dg_memchr_avx2((size_t)b, (size_t)(b + s), '@'); }
static uint64_t w_c_memchr(const uint8_t *b, size_t s) { return c_memchr_avx2_swar(b, b + s, '@'); }
static uint64_t w_d_count(const uint8_t *b, size_t s) { return dw_dg_count_byte_avx2((size_t)b, (size_t)(b + s), '\n'); }
static uint64_t w_c_count(const uint8_t *b, size_t s) { return c_count_byte_avx2_swar(b, b + s, '\n'); }
static uint64_t w_d_memmem(const uint8_t *b, size_t s) { return dw_dg_memmem_avx2((size_t)b, (size_t)(b + s), (size_t)NEEDLE, 28, 0, 25); }
static uint64_t w_c_memmem(const uint8_t *b, size_t s) { return c_memmem_avx2_swar(b, b + s, (const uint8_t*)NEEDLE, 28, 0, 25); }
static uint64_t w_d_ci(const uint8_t *b, size_t s) { return dw_dg_memmem_ci_avx2((size_t)b, (size_t)(b + s), (size_t)NEEDLE_LO, 28, 0, 25); }
static uint64_t w_c_ci(const uint8_t *b, size_t s) { return c_memmem_ci_avx2_swar(b, b + s, (const uint8_t*)NEEDLE_LO, 28, 0, 25); }
static uint64_t w_d_pair3(const uint8_t *b, size_t s) { return dw_dg_memchr3_pair_avx2((size_t)b, (size_t)(b + s), PACK3); }
static uint64_t w_c_pair3(const uint8_t *b, size_t s) { return c_memchr3_pair_avx2_swar(b, b + s, PACK3); }

int main(void) {
    size_t sz_l2 = 512 * 1024;
    uint8_t *buf_l2 = aligned_alloc(64, sz_l2);
    for (size_t i = 0; i < sz_l2; i++) buf_l2[i] = (i % 70 == 69) ? '\n' : (uint8_t)('a' + (i % 20));
    printf("=== L2-HOT (512 KiB x 500 = 256 MiB, pure CPU codegen speed!) ===\n");
    run_pair("1. memchr (SIMD+SWAR 144B)", sz_l2, 500, w_d_memchr, w_c_memchr, buf_l2);
    run_pair("2. count_nl (SIMD+SWAR 144B)", sz_l2, 500, w_d_count, w_c_count, buf_l2);
    run_pair("3. memmem (SIMD+SWAR 136B)", sz_l2, 500, w_d_memmem, w_c_memmem, buf_l2);
    run_pair("4. memmem_ci (SIMD+SWAR 136B)", sz_l2, 500, w_d_ci, w_c_ci, buf_l2);
    run_pair("5. memchr3_pair (64B+SWAR)", sz_l2, 500, w_d_pair3, w_c_pair3, buf_l2);

    size_t sz_ram = 64 * 1024 * 1024;
    uint8_t *buf_ram = aligned_alloc(64, sz_ram);
    for (size_t i = 0; i < sz_ram; i++) buf_ram[i] = (i % 70 == 69) ? '\n' : (uint8_t)('a' + (i % 20));
    printf("\n=== DRAM (64 MiB x 4 = 256 MiB) ===\n");
    run_pair("1. memchr (SIMD+SWAR 144B)", sz_ram, 4, w_d_memchr, w_c_memchr, buf_ram);
    run_pair("2. count_nl (SIMD+SWAR 144B)", sz_ram, 4, w_d_count, w_c_count, buf_ram);
    run_pair("3. memmem (SIMD+SWAR 136B)", sz_ram, 4, w_d_memmem, w_c_memmem, buf_ram);
    run_pair("4. memmem_ci (SIMD+SWAR 136B)", sz_ram, 4, w_d_ci, w_c_ci, buf_ram);
    run_pair("5. memchr3_pair (64B+SWAR)", sz_ram, 4, w_d_pair3, w_c_pair3, buf_ram);
    return 0;
}
"""


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)
        obj = tdir / "dew_scan.o"
        csrc = tdir / "harness.c"
        exe = tdir / "bench"
        subprocess.run(
            ["dew", "compile", "--opt", "release", "--cpu=x86-64-v3", "--emit-obj", "-o", str(obj),
             str(ROOT / "userspace/dewgrep/simd_scan.dew")],
            check=True,
        )
        csrc.write_text(C_HARNESS, encoding="utf-8")
        subprocess.run(["clang", "-O3", "-march=x86-64-v3", str(csrc), str(obj), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    main()
