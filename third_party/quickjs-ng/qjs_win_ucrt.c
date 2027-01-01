/*
 * Minimal UCRT inline-stdio & C99 fpclassify wrappers for Windows PE static
 * linking of quickjs-ng against ucrtbase.dll (without libmingwex/libucrt.a).
 */
#ifdef _WIN32
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <math.h>

#define QJS_UCRT_SNPRINTF_OPTS 0x0000000000000002ULL

int vsnprintf(char *buf, size_t len, const char *fmt, va_list ap) {
    int r = __stdio_common_vsprintf(QJS_UCRT_SNPRINTF_OPTS, buf, len, fmt, NULL, ap);
    return r < 0 ? -1 : r;
}

int snprintf(char *buf, size_t len, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(buf, len, fmt, ap);
    va_end(ap);
    return r;
}

int fprintf(FILE *stream, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = __stdio_common_vfprintf(0, stream, fmt, NULL, ap);
    va_end(ap);
    return r;
}

int printf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = __stdio_common_vfprintf(0, __acrt_iob_func(1), fmt, NULL, ap);
    va_end(ap);
    return r;
}

int __isnan(double x) { return x != x; }
int __isnanf(float x) { return x != x; }

int __signbit(double x) {
    union { double d; uint64_t u; } v;
    v.d = x;
    return (int)(v.u >> 63);
}

int __fpclassify(double x) {
    union { double d; uint64_t u; } v;
    v.d = x;
    uint64_t exp = (v.u >> 52) & 0x7FFULL;
    uint64_t frac = v.u & 0x000FFFFFFFFFFFFFULL;
    if (exp == 0) return frac == 0 ? FP_ZERO : FP_SUBNORMAL;
    if (exp == 0x7FFULL) return frac == 0 ? FP_INFINITE : FP_NAN;
    return FP_NORMAL;
}

#if defined(__x86_64__)
__asm__(
    ".text\n"
    ".globl ___chkstk_ms\n"
    "___chkstk_ms:\n"
    "  pushq %rcx\n"
    "  pushq %rax\n"
    "  cmpq $0x1000, %rax\n"
    "  leaq 24(%rsp), %rcx\n"
    "  jb 2f\n"
    "1:\n"
    "  subq $0x1000, %rcx\n"
    "  orq $0, (%rcx)\n"
    "  subq $0x1000, %rax\n"
    "  cmpq $0x1000, %rax\n"
    "  ja 1b\n"
    "2:\n"
    "  subq %rax, %rcx\n"
    "  orq $0, (%rcx)\n"
    "  popq %rax\n"
    "  popq %rcx\n"
    "  ret\n"
);
#elif defined(__aarch64__)
__asm__(
    ".text\n"
    ".globl __chkstk\n"
    "__chkstk:\n"
    "  sub x16, sp, x15, lsl #4\n"
    "  mov x17, sp\n"
    "1:\n"
    "  sub x17, x17, #0x1000\n"
    "  cmp x17, x16\n"
    "  b.ls 2f\n"
    "  ldr xzr, [x17]\n"
    "  b 1b\n"
    "2:\n"
    "  ldr xzr, [x16]\n"
    "  ret\n"
);
#endif
#endif
