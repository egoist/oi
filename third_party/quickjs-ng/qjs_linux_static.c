/*
 * Self-contained static Linux (x86_64 / aarch64) C runtime & IEEE-754 libm
 * for statically linking quickjs-ng into Grace executables with zero DT_NEEDED
 * (no libc.so.6, libm.so.6, libpthread.so.0, libdl.so.2, or ld-linux).
 *
 * Compiled only on Linux targets (like qjs_win_ucrt.c on Windows).
 * All functions use raw Linux syscalls and freestanding C99 / IEEE-754 math.
 */
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include "dtoa.h"

/* ---- Raw Linux syscalls (x86_64 & aarch64) -------------------------------- */

#if defined(__x86_64__)
#define SYS_read          0
#define SYS_write         1
#define SYS_close         3
#define SYS_mmap          9
#define SYS_munmap        11
#define SYS_mremap        25
#define SYS_getpid        39
#define SYS_kill          62
#define SYS_futex         202
#define SYS_clock_gettime 228
#define SYS_openat        257

static inline long qjs_sys1(long n, long a1) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1) : "rcx", "r11", "memory");
    return r;
}
static inline long qjs_sys2(long n, long a1, long a2) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2) : "rcx", "r11", "memory");
    return r;
}
static inline long qjs_sys3(long n, long a1, long a2, long a3) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
    return r;
}
static inline long qjs_sys4(long n, long a1, long a2, long a3, long a4) {
    long r;
    register long r10 __asm__("r10") = a4;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10) : "rcx", "r11", "memory");
    return r;
}
static inline long qjs_sys6(long n, long a1, long a2, long a3, long a4, long a5, long a6) {
    long r;
    register long r10 __asm__("r10") = a4;
    register long r8  __asm__("r8")  = a5;
    register long r9  __asm__("r9")  = a6;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return r;
}
#elif defined(__aarch64__)
#define SYS_openat        56
#define SYS_close         57
#define SYS_read          63
#define SYS_write         64
#define SYS_futex         98
#define SYS_clock_gettime 113
#define SYS_kill          129
#define SYS_getpid        172
#define SYS_munmap        215
#define SYS_mremap        216
#define SYS_mmap          222

static inline long qjs_sys1(long n, long a1) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
    return x0;
}
static inline long qjs_sys2(long n, long a1, long a2) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory");
    return x0;
}
static inline long qjs_sys3(long n, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}
static inline long qjs_sys4(long n, long a1, long a2, long a3, long a4) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    register long x3 __asm__("x3") = a4;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
    return x0;
}
static inline long qjs_sys6(long n, long a1, long a2, long a3, long a4, long a5, long a6) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    register long x3 __asm__("x3") = a4;
    register long x4 __asm__("x4") = a5;
    register long x5 __asm__("x5") = a6;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory");
    return x0;
}
#endif

static void qjs_write_all(int fd, const char *p, size_t n) {
    while (n > 0) {
        long r = qjs_sys3(SYS_write, fd, (long)p, (long)n);
        if (r == -4) continue; /* EINTR */
        if (r <= 0) break;
        p += (size_t)r;
        n -= (size_t)r;
    }
}

void abort(void) {
    long pid = qjs_sys1(SYS_getpid, 0);
    qjs_sys2(SYS_kill, pid, 6 /* SIGABRT */);
    __builtin_trap();
}

/* ---- String & memory primitives ------------------------------------------- */

void *memcpy(void *dst, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (n >= 8) {
        uint64_t v;
        __builtin_memcpy(&v, s, 8);
        __builtin_memcpy(d, &v, 8);
        d += 8; s += 8; n -= 8;
    }
    while (n--) *d++ = *s++;
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    if (d == s || n == 0) return dst;
    if (d < s) {
        while (n--) *d++ = *s++;
    } else {
        d += n; s += n;
        while (n--) *--d = *--s;
    }
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    unsigned char v = (unsigned char)c;
    uint64_t v8 = (uint64_t)v * 0x0101010101010101ULL;
    while (n >= 8) {
        __builtin_memcpy(d, &v8, 8);
        d += 8; n -= 8;
    }
    while (n--) *d++ = v;
    return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *x = (const unsigned char *)a;
    const unsigned char *y = (const unsigned char *)b;
    while (n--) {
        if (*x != *y) return (int)*x - (int)*y;
        x++; y++;
    }
    return 0;
}

int bcmp(const void *a, const void *b, size_t n) {
    return memcmp(a, b, n);
}

void *memchr(const void *s, int c, size_t n) {
    const unsigned char *p = (const unsigned char *)s;
    unsigned char v = (unsigned char)c;
    while (n--) {
        if (*p == v) return (void *)p;
        p++;
    }
    return NULL;
}

size_t strlen(const char *s) {
    const char *p = s;
    while (*p) p++;
    return (size_t)(p - s);
}

int strcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

int strncmp(const char *a, const char *b, size_t n) {
    while (n--) {
        if (*a != *b || !*a) return (int)(unsigned char)*a - (int)(unsigned char)*b;
        a++; b++;
    }
    return 0;
}

char *strcpy(char *dst, const char *src) {
    char *d = dst;
    while ((*d++ = *src++)) {}
    return dst;
}

char *stpcpy(char *dst, const char *src) {
    while ((*dst = *src)) { dst++; src++; }
    return dst;
}

char *strncpy(char *dst, const char *src, size_t n) {
    char *d = dst;
    while (n && (*d = *src)) { d++; src++; n--; }
    while (n--) *d++ = '\0';
    return dst;
}

char *strchr(const char *s, int c) {
    char v = (char)c;
    for (;;) {
        if (*s == v) return (char *)s;
        if (!*s) return NULL;
        s++;
    }
}

char *strrchr(const char *s, int c) {
    char v = (char)c;
    const char *last = NULL;
    for (;;) {
        if (*s == v) last = s;
        if (!*s) return (char *)last;
        s++;
    }
}

char *strstr(const char *hay, const char *needle) {
    if (!*needle) return (char *)hay;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        if (*p == *needle && memcmp(p, needle, nlen) == 0) return (char *)p;
    }
    return NULL;
}

/* ---- Segregated slab + mmap allocator (zero startup RSS until called) ----- */

#define QJS_MAGIC_SLAB 0x514A53534C414231ULL
#define QJS_MAGIC_MMAP 0x514A534D4D415031ULL
#define QJS_NUM_CLS    11
#define QJS_SLAB_BYTES 16384ULL

static const size_t qjs_cls_sz[QJS_NUM_CLS] = {
    16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384
};

typedef struct {
    uint64_t magic;
    uint64_t meta; /* class index for SLAB, total map bytes for MMAP */
} qjs_hdr_t;

typedef struct qjs_free_node {
    struct qjs_free_node *next;
} qjs_free_node_t;

static volatile int qjs_alloc_lock = 0;
static qjs_free_node_t *qjs_freelist[QJS_NUM_CLS];

static inline void qjs_lock_acquire(volatile int *lk) {
    while (__atomic_exchange_n(lk, 1, __ATOMIC_ACQUIRE)) {
        while (__atomic_load_n(lk, __ATOMIC_RELAXED)) {
#if defined(__x86_64__)
            __asm__ volatile("pause");
#elif defined(__aarch64__)
            __asm__ volatile("yield");
#endif
        }
    }
}
static inline void qjs_lock_release(volatile int *lk) {
    __atomic_store_n(lk, 0, __ATOMIC_RELEASE);
}

static void *qjs_mmap(size_t len) {
    /* PROT_READ|PROT_WRITE=3, MAP_PRIVATE|MAP_ANONYMOUS=0x22 */
    long r = qjs_sys6(SYS_mmap, 0, (long)len, 3, 0x22, -1, 0);
    if (r < 0 && r > -4096) return NULL;
    return (void *)r;
}

static int qjs_size_to_cls(size_t n) {
    for (int i = 0; i < QJS_NUM_CLS; i++) {
        if (n <= qjs_cls_sz[i]) return i;
    }
    return -1;
}

void *malloc(size_t size) {
    if (size == 0) size = 1;
    int cls = qjs_size_to_cls(size);
    if (cls >= 0) {
        qjs_lock_acquire(&qjs_alloc_lock);
        qjs_free_node_t *node = qjs_freelist[cls];
        if (!node) {
            size_t stride = qjs_cls_sz[cls] + sizeof(qjs_hdr_t);
            size_t slab_sz = QJS_SLAB_BYTES;
            if (stride * 4 > slab_sz) slab_sz = ((stride * 4 + 4095) & ~4095ULL);
            unsigned char *slab = (unsigned char *)qjs_mmap(slab_sz);
            if (!slab) {
                qjs_lock_release(&qjs_alloc_lock);
                return NULL;
            }
            size_t count = slab_sz / stride;
            for (size_t i = 0; i < count; i++) {
                qjs_hdr_t *h = (qjs_hdr_t *)(slab + i * stride);
                h->magic = QJS_MAGIC_SLAB;
                h->meta = (uint64_t)cls;
                qjs_free_node_t *fn = (qjs_free_node_t *)(h + 1);
                fn->next = node;
                node = fn;
            }
            qjs_freelist[cls] = node;
        }
        qjs_freelist[cls] = node->next;
        qjs_lock_release(&qjs_alloc_lock);
        return (void *)node;
    }
    if (size > (size_t)-4096 - sizeof(qjs_hdr_t)) return NULL;
    size_t map_sz = (size + sizeof(qjs_hdr_t) + 4095) & ~4095ULL;
    qjs_hdr_t *h = (qjs_hdr_t *)qjs_mmap(map_sz);
    if (!h) return NULL;
    h->magic = QJS_MAGIC_MMAP;
    h->meta = (uint64_t)map_sz;
    return (void *)(h + 1);
}

void *calloc(size_t nmemb, size_t size) {
    if (nmemb != 0 && size > (size_t)-1 / nmemb) return NULL;
    size_t total = nmemb * size;
    void *p = malloc(total);
    if (p && total > 0) memset(p, 0, total);
    return p;
}

size_t malloc_usable_size(void *ptr) {
    if (!ptr) return 0;
    qjs_hdr_t *h = ((qjs_hdr_t *)ptr) - 1;
    if (h->magic == QJS_MAGIC_SLAB && h->meta < QJS_NUM_CLS) return qjs_cls_sz[h->meta];
    if (h->magic == QJS_MAGIC_MMAP && h->meta >= sizeof(qjs_hdr_t)) return (size_t)h->meta - sizeof(qjs_hdr_t);
    return 0;
}

void free(void *ptr) {
    if (!ptr) return;
    qjs_hdr_t *h = ((qjs_hdr_t *)ptr) - 1;
    if (h->magic == QJS_MAGIC_SLAB && h->meta < QJS_NUM_CLS) {
        int cls = (int)h->meta;
        qjs_lock_acquire(&qjs_alloc_lock);
        qjs_free_node_t *fn = (qjs_free_node_t *)ptr;
        fn->next = qjs_freelist[cls];
        qjs_freelist[cls] = fn;
        qjs_lock_release(&qjs_alloc_lock);
        return;
    }
    if (h->magic == QJS_MAGIC_MMAP) {
        size_t map_sz = (size_t)h->meta;
        h->magic = 0;
        qjs_sys2(SYS_munmap, (long)h, (long)map_sz);
    }
}

void *realloc(void *ptr, size_t size) {
    if (!ptr) return malloc(size);
    if (size == 0) { free(ptr); return NULL; }
    size_t old_sz = malloc_usable_size(ptr);
    if (size <= old_sz && (old_sz <= 16384 || size >= old_sz / 2)) return ptr;
    qjs_hdr_t *h = ((qjs_hdr_t *)ptr) - 1;
    if (h->magic == QJS_MAGIC_MMAP && size > 16384) {
        size_t new_map = (size + sizeof(qjs_hdr_t) + 4095) & ~4095ULL;
        long r = qjs_sys4(SYS_mremap, (long)h, (long)h->meta, (long)new_map, 1 /* MREMAP_MAYMOVE */);
        if (!(r < 0 && r > -4096)) {
            qjs_hdr_t *nh = (qjs_hdr_t *)r;
            nh->magic = QJS_MAGIC_MMAP;
            nh->meta = (uint64_t)new_map;
            return (void *)(nh + 1);
        }
    }
    void *np = malloc(size);
    if (!np) return NULL;
    memcpy(np, ptr, old_sz < size ? old_sz : size);
    free(ptr);
    return np;
}

/* ---- strtod (reuses QuickJS's own exact dtoa.c js_atod) ------------------- */

double strtod(const char *s, char **endptr) {
    const char *p = s;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == '\f' || *p == '\v') p++;
    const char *next = p;
    JSATODTempMem tmp;
    double v = js_atod(p, &next, 10, 0, &tmp);
    if (endptr) *endptr = (char *)(next == p ? s : next);
    return v;
}

/* ---- Minimal POSIX time & TZif /etc/localtime support --------------------- */

struct qjs_timespec { long tv_sec; long tv_nsec; };
struct qjs_timeval  { long tv_sec; long tv_usec; };
struct qjs_tm {
    int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst;
    long tm_gmtoff;
    const char *tm_zone;
};

int clock_gettime(int clk_id, void *tp) {
    long r = qjs_sys2(SYS_clock_gettime, clk_id, (long)tp);
    return r < 0 ? -1 : 0;
}

int gettimeofday(void *tv, void *tz) {
    (void)tz;
    struct qjs_timespec ts;
    if (clock_gettime(0 /* CLOCK_REALTIME */, &ts) != 0) return -1;
    struct qjs_timeval *out = (struct qjs_timeval *)tv;
    if (out) {
        out->tv_sec = ts.tv_sec;
        out->tv_usec = ts.tv_nsec / 1000;
    }
    return 0;
}

static uint32_t qjs_be32(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static int64_t qjs_be64s(const unsigned char *p) {
    uint64_t hi = qjs_be32(p), lo = qjs_be32(p + 4);
    return (int64_t)((hi << 32) | lo);
}

static unsigned char qjs_tz_buf[16384];
static int qjs_tz_len = -1;

static void qjs_load_tz(void) {
    if (qjs_tz_len >= 0) return;
    qjs_tz_len = 0;
    /* AT_FDCWD = -100, O_RDONLY|O_CLOEXEC = 0x80000 */
    long fd = qjs_sys4(SYS_openat, -100, (long)"/etc/localtime", 0x80000, 0);
    if (fd < 0) return;
    int off = 0;
    while (off < (int)sizeof(qjs_tz_buf)) {
        long r = qjs_sys3(SYS_read, fd, (long)(qjs_tz_buf + off), (long)(sizeof(qjs_tz_buf) - (size_t)off));
        if (r == -4) continue;
        if (r <= 0) break;
        off += (int)r;
    }
    qjs_sys1(SYS_close, fd);
    if (off >= 44 && memcmp(qjs_tz_buf, "TZif", 4) == 0) qjs_tz_len = off;
}

static void qjs_tz_lookup(int64_t t, int32_t *out_gmtoff, int *out_isdst) {
    *out_gmtoff = 0;
    *out_isdst = 0;
    qjs_load_tz();
    if (qjs_tz_len < 44) return;
    const unsigned char *b = qjs_tz_buf;
    int ver = b[4];
    int use64 = (ver == '2' || ver == '3');
    size_t hdr_off = 0;
    if (use64) {
        uint32_t isut = qjs_be32(b + 20), isstd = qjs_be32(b + 24), leap = qjs_be32(b + 28);
        uint32_t ntime = qjs_be32(b + 32), ntype = qjs_be32(b + 36), nchar = qjs_be32(b + 40);
        size_t v1_sz = 44 + (size_t)ntime * 5 + (size_t)ntype * 6 + nchar + (size_t)leap * 8 + isstd + isut;
        if (v1_sz + 44 <= (size_t)qjs_tz_len && memcmp(b + v1_sz, "TZif", 4) == 0) {
            hdr_off = v1_sz;
        } else {
            use64 = 0;
        }
    }
    const unsigned char *h = b + hdr_off;
    uint32_t ntime = qjs_be32(h + 32);
    uint32_t ntype = qjs_be32(h + 36);
    if (ntype == 0) return;
    size_t tsz = use64 ? 8 : 4;
    size_t trans_off = hdr_off + 44;
    size_t idx_off = trans_off + (size_t)ntime * tsz;
    size_t type_off = idx_off + (size_t)ntime;
    if (type_off + (size_t)ntype * 6 > (size_t)qjs_tz_len) return;
    uint32_t ti = 0;
    if (ntime > 0) {
        int64_t t0 = use64 ? qjs_be64s(b + trans_off) : (int64_t)(int32_t)qjs_be32(b + trans_off);
        if (t >= t0) {
            uint32_t lo = 0, hi = ntime;
            while (lo + 1 < hi) {
                uint32_t mid = lo + (hi - lo) / 2;
                int64_t tm = use64 ? qjs_be64s(b + trans_off + (size_t)mid * tsz)
                                   : (int64_t)(int32_t)qjs_be32(b + trans_off + (size_t)mid * tsz);
                if (tm <= t) lo = mid; else hi = mid;
            }
            ti = b[idx_off + lo];
        } else {
            for (uint32_t i = 0; i < ntype; i++) {
                if (b[type_off + i * 6 + 4] == 0) { ti = i; break; }
            }
        }
    }
    if (ti >= ntype) ti = 0;
    *out_gmtoff = (int32_t)qjs_be32(b + type_off + ti * 6);
    *out_isdst = (int)b[type_off + ti * 6 + 4];
}

void *localtime_r(const long *timep, void *result) {
    struct qjs_tm *tm = (struct qjs_tm *)result;
    int64_t sec = timep ? (int64_t)*timep : 0;
    int32_t gmtoff = 0;
    int isdst = 0;
    qjs_tz_lookup(sec, &gmtoff, &isdst);
    int64_t local = sec + gmtoff;
    int64_t days = local / 86400;
    int64_t rem = local % 86400;
    if (rem < 0) { rem += 86400; days -= 1; }
    /* Howard Hinnant civil-from-days algorithm */
    int64_t z = days + 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    uint64_t doe = (uint64_t)(z - era * 146097);
    uint64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t y = (int64_t)yoe + era * 400;
    uint64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    uint64_t mp = (5 * doy + 2) / 153;
    uint64_t d = doy - (153 * mp + 2) / 5 + 1;
    uint64_t m = mp < 10 ? mp + 3 : mp - 9;
    y += (m <= 2);
    int is_leap = (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0));
    static const int mdays[12] = { 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334 };
    int yday = mdays[m - 1] + (int)(d - 1) + (m > 2 && is_leap ? 1 : 0);
    int wday = (int)((days + 4) % 7);
    if (wday < 0) wday += 7;
    tm->tm_sec = (int)(rem % 60);
    tm->tm_min = (int)((rem / 60) % 60);
    tm->tm_hour = (int)(rem / 3600);
    tm->tm_mday = (int)d;
    tm->tm_mon = (int)(m - 1);
    tm->tm_year = (int)(y - 1900);
    tm->tm_wday = wday;
    tm->tm_yday = yday;
    tm->tm_isdst = isdst;
    tm->tm_gmtoff = (long)gmtoff;
    tm->tm_zone = "UTC";
    return result;
}

/* ---- Minimal freestanding stdio (vsnprintf / snprintf / printf / fprintf) - */

static void qjs_out_ch(char *buf, size_t size, size_t *pos, char c) {
    if (*pos + 1 < size) buf[*pos] = c;
    (*pos)++;
}

static void qjs_out_str(char *buf, size_t size, size_t *pos, const char *s, int len, int width, int left, char pad) {
    int padn = width > len ? width - len : 0;
    if (!left) while (padn-- > 0) qjs_out_ch(buf, size, pos, pad);
    for (int i = 0; i < len; i++) qjs_out_ch(buf, size, pos, s[i]);
    if (left) while (padn-- > 0) qjs_out_ch(buf, size, pos, ' ');
}

int vsnprintf(char *buf, size_t size, const char *fmt, va_list ap) {
    size_t pos = 0;
    if (!buf) size = 0;
    while (*fmt) {
        if (*fmt != '%') {
            qjs_out_ch(buf, size, &pos, *fmt++);
            continue;
        }
        fmt++;
        if (*fmt == '%') { qjs_out_ch(buf, size, &pos, '%'); fmt++; continue; }
        int left = 0, plus = 0, zero = 0, alt = 0;
        for (;;) {
            if (*fmt == '-') left = 1;
            else if (*fmt == '+') plus = 1;
            else if (*fmt == '0') zero = 1;
            else if (*fmt == '#') alt = 1;
            else if (*fmt == ' ') {}
            else break;
            fmt++;
        }
        int width = 0;
        if (*fmt == '*') { width = va_arg(ap, int); fmt++; if (width < 0) { left = 1; width = -width; } }
        else while (*fmt >= '0' && *fmt <= '9') { width = width * 10 + (*fmt++ - '0'); }
        int prec = -1;
        if (*fmt == '.') {
            fmt++;
            prec = 0;
            if (*fmt == '*') { prec = va_arg(ap, int); fmt++; }
            else while (*fmt >= '0' && *fmt <= '9') { prec = prec * 10 + (*fmt++ - '0'); }
        }
        int lng = 0;
        while (*fmt == 'l' || *fmt == 'z' || *fmt == 'h' || *fmt == 'j' || *fmt == 't') {
            if (*fmt == 'l') lng++;
            else if (*fmt == 'z' || *fmt == 'j' || *fmt == 't') lng = 2;
            fmt++;
        }
        char spec = *fmt ? *fmt++ : 0;
        char tmp[128];
        if (spec == 's') {
            const char *s = va_arg(ap, const char *);
            if (!s) s = "(null)";
            int len = 0;
            if (prec >= 0) { while (len < prec && s[len]) len++; }
            else len = (int)strlen(s);
            qjs_out_str(buf, size, &pos, s, len, width, left, ' ');
        } else if (spec == 'c') {
            char ch = (char)va_arg(ap, int);
            qjs_out_str(buf, size, &pos, &ch, 1, width, left, ' ');
        } else if (spec == 'd' || spec == 'i' || spec == 'u' || spec == 'x' || spec == 'X' || spec == 'o' || spec == 'p') {
            int is_signed = (spec == 'd' || spec == 'i');
            int base = (spec == 'x' || spec == 'X' || spec == 'p') ? 16 : (spec == 'o' ? 8 : 10);
            const char *digs = (spec == 'X') ? "0123456789ABCDEF" : "0123456789abcdef";
            uint64_t uv = 0;
            int neg = 0;
            if (spec == 'p') {
                uv = (uintptr_t)va_arg(ap, void *);
                alt = 1;
            } else if (is_signed) {
                int64_t sv = (lng >= 2) ? va_arg(ap, long long) : (lng == 1 ? va_arg(ap, long) : va_arg(ap, int));
                if (sv < 0) { neg = 1; uv = (uint64_t)(-(sv + 1)) + 1ULL; } else uv = (uint64_t)sv;
            } else {
                uv = (lng >= 2) ? va_arg(ap, unsigned long long) : (lng == 1 ? va_arg(ap, unsigned long) : va_arg(ap, unsigned int));
            }
            int n = 0;
            if (uv == 0 && prec != 0) tmp[n++] = '0';
            while (uv > 0) { tmp[n++] = digs[uv % (uint64_t)base]; uv /= (uint64_t)base; }
            while (n < prec && n < 100) tmp[n++] = '0';
            char pfx[4]; int pn = 0;
            if (neg) pfx[pn++] = '-';
            else if (plus && is_signed) pfx[pn++] = '+';
            if (alt && base == 16) { pfx[pn++] = '0'; pfx[pn++] = (spec == 'X' ? 'X' : 'x'); }
            int tot = pn + n;
            int padn = width > tot ? width - tot : 0;
            if (!left && !(zero && prec < 0)) while (padn-- > 0) qjs_out_ch(buf, size, &pos, ' ');
            for (int i = 0; i < pn; i++) qjs_out_ch(buf, size, &pos, pfx[i]);
            if (!left && zero && prec < 0) while (padn-- > 0) qjs_out_ch(buf, size, &pos, '0');
            for (int i = n - 1; i >= 0; i--) qjs_out_ch(buf, size, &pos, tmp[i]);
            if (left) while (padn-- > 0) qjs_out_ch(buf, size, &pos, ' ');
        } else if (spec == 'f' || spec == 'F' || spec == 'g' || spec == 'G' || spec == 'e' || spec == 'E') {
            double dv = va_arg(ap, double);
            JSDTOATempMem dtmp;
            int n = (int)js_dtoa(tmp, dv, 10, 0, JS_DTOA_FORMAT_FREE, &dtmp);
            qjs_out_str(buf, size, &pos, tmp, n, width, left, ' ');
        }
    }
    if (size > 0) buf[pos < size ? pos : size - 1] = '\0';
    return (int)pos;
}

int snprintf(char *buf, size_t size, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return r;
}

int fprintf(void *stream, const char *fmt, ...) {
    (void)stream;
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) {
        size_t w = (size_t)n < sizeof(buf) - 1 ? (size_t)n : sizeof(buf) - 1;
        qjs_write_all(2, buf, w);
    }
    return n;
}

int printf(const char *fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) {
        size_t w = (size_t)n < sizeof(buf) - 1 ? (size_t)n : sizeof(buf) - 1;
        qjs_write_all(1, buf, w);
    }
    return n;
}

size_t fwrite(const void *ptr, size_t size, size_t nmemb, void *stream) {
    (void)stream;
    size_t tot = size * nmemb;
    if (tot > 0) qjs_write_all(2, (const char *)ptr, tot);
    return nmemb;
}

int fputc(int c, void *stream) {
    (void)stream;
    char ch = (char)c;
    qjs_write_all(2, &ch, 1);
    return (unsigned char)ch;
}

int putchar(int c) {
    char ch = (char)c;
    qjs_write_all(1, &ch, 1);
    return (unsigned char)ch;
}

int fputs(const char *s, void *stream) {
    (void)stream;
    if (s) qjs_write_all(2, s, strlen(s));
    return 0;
}

int puts(const char *s) {
    if (s) qjs_write_all(1, s, strlen(s));
    qjs_write_all(1, "\n", 1);
    return 0;
}

/* ---- Linux futex pthreads (mutex / cond / once) --------------------------- */

#define QJS_FUTEX_WAIT_PRIV 128
#define QJS_FUTEX_WAKE_PRIV 129

int pthread_once(int *once_control, void (*init_routine)(void)) {
    int s = __atomic_load_n(once_control, __ATOMIC_ACQUIRE);
    if (s == 2) return 0;
    int expected = 0;
    if (__atomic_compare_exchange_n(once_control, &expected, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        if (init_routine) init_routine();
        __atomic_store_n(once_control, 2, __ATOMIC_RELEASE);
        qjs_sys4(SYS_futex, (long)once_control, QJS_FUTEX_WAKE_PRIV, 0x7fffffff, 0);
        return 0;
    }
    while ((s = __atomic_load_n(once_control, __ATOMIC_ACQUIRE)) != 2) {
        qjs_sys4(SYS_futex, (long)once_control, QJS_FUTEX_WAIT_PRIV, s, 0);
    }
    return 0;
}

int pthread_mutex_init(void *mutex, const void *attr) {
    (void)attr;
    if (mutex) *(int *)mutex = 0;
    return 0;
}

int pthread_mutex_lock(void *mutex) {
    int *m = (int *)mutex;
    int expected = 0;
    if (__atomic_compare_exchange_n(m, &expected, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return 0;
    for (;;) {
        if (expected == 2 || __atomic_exchange_n(m, 2, __ATOMIC_ACQUIRE) != 0) {
            qjs_sys4(SYS_futex, (long)m, QJS_FUTEX_WAIT_PRIV, 2, 0);
        }
        expected = 0;
        if (__atomic_compare_exchange_n(m, &expected, 2, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return 0;
    }
}

int pthread_mutex_unlock(void *mutex) {
    int *m = (int *)mutex;
    if (__atomic_fetch_sub(m, 1, __ATOMIC_RELEASE) != 1) {
        __atomic_store_n(m, 0, __ATOMIC_RELEASE);
        qjs_sys4(SYS_futex, (long)m, QJS_FUTEX_WAKE_PRIV, 1, 0);
    }
    return 0;
}

int pthread_condattr_init(void *attr) { if (attr) *(int *)attr = 0; return 0; }
int pthread_condattr_destroy(void *attr) { (void)attr; return 0; }
int pthread_condattr_setclock(void *attr, int clk) { if (attr) *(int *)attr = clk; return 0; }

int pthread_cond_init(void *cond, const void *attr) {
    if (cond) {
        int *c = (int *)cond;
        c[0] = 0; /* seq */
        c[1] = attr ? *(const int *)attr : 0; /* clock_id */
    }
    return 0;
}
int pthread_cond_destroy(void *cond) { (void)cond; return 0; }

int pthread_cond_signal(void *cond) {
    int *c = (int *)cond;
    __atomic_fetch_add(&c[0], 1, __ATOMIC_RELEASE);
    qjs_sys4(SYS_futex, (long)&c[0], QJS_FUTEX_WAKE_PRIV, 1, 0);
    return 0;
}

int pthread_cond_wait(void *cond, void *mutex) {
    int *c = (int *)cond;
    int seq = __atomic_load_n(&c[0], __ATOMIC_ACQUIRE);
    pthread_mutex_unlock(mutex);
    qjs_sys4(SYS_futex, (long)&c[0], QJS_FUTEX_WAIT_PRIV, seq, 0);
    pthread_mutex_lock(mutex);
    return 0;
}

int pthread_cond_timedwait(void *cond, void *mutex, const void *abstime) {
    int *c = (int *)cond;
    int seq = __atomic_load_n(&c[0], __ATOMIC_ACQUIRE);
    const struct qjs_timespec *abs_ts = (const struct qjs_timespec *)abstime;
    struct qjs_timespec now, rel;
    clock_gettime(c[1], &now);
    rel.tv_sec = abs_ts->tv_sec - now.tv_sec;
    rel.tv_nsec = abs_ts->tv_nsec - now.tv_nsec;
    if (rel.tv_nsec < 0) { rel.tv_sec -= 1; rel.tv_nsec += 1000000000L; }
    if (rel.tv_sec < 0) return 110; /* ETIMEDOUT */
    pthread_mutex_unlock(mutex);
    long r = qjs_sys4(SYS_futex, (long)&c[0], QJS_FUTEX_WAIT_PRIV, seq, (long)&rel);
    pthread_mutex_lock(mutex);
    return (r == -110) ? 110 : 0;
}

/* ---- Freestanding IEEE-754 double math (31 functions needed by QuickJS) --- */

static inline uint64_t qjs_d2u(double x) { union { double d; uint64_t u; } v = { x }; return v.u; }
static inline double   qjs_u2d(uint64_t u) { union { uint64_t u; double d; } v = { u }; return v.d; }
static inline double   qjs_fabs(double x) { return qjs_u2d(qjs_d2u(x) & 0x7fffffffffffffffULL); }
static inline int      qjs_isnan(double x) { return x != x; }
static inline int      qjs_isinf(double x) { return (qjs_d2u(x) & 0x7fffffffffffffffULL) == 0x7ff0000000000000ULL; }
static inline double   qjs_copysign(double x, double y) {
    return qjs_u2d((qjs_d2u(x) & 0x7fffffffffffffffULL) | (qjs_d2u(y) & 0x8000000000000000ULL));
}

int abs(int x) { return x < 0 ? -x : x; }
double fabs(double x) { return qjs_fabs(x); }
double copysign(double x, double y) { return qjs_copysign(x, y); }

double sqrt(double x) {
#if defined(__x86_64__)
    __asm__("sqrtsd %1, %0" : "=x"(x) : "x"(x));
    return x;
#elif defined(__aarch64__)
    __asm__("fsqrt %d0, %d1" : "=w"(x) : "w"(x));
    return x;
#endif
}

double trunc(double x) {
    uint64_t u = qjs_d2u(x);
    int e = (int)((u >> 52) & 0x7ff) - 1023;
    if (e >= 52) return x;
    if (e < 0) return qjs_u2d(u & 0x8000000000000000ULL);
    uint64_t mask = (1ULL << (52 - e)) - 1ULL;
    return qjs_u2d(u & ~mask);
}

double floor(double x) {
    double t = trunc(x);
    if (x < t) return t - 1.0;
    return t;
}

double ceil(double x) {
    double t = trunc(x);
    if (x > t) return t + 1.0;
    return t;
}

double round(double x) {
    if (qjs_isnan(x) || qjs_isinf(x)) return x;
    double ax = qjs_fabs(x);
    if (ax >= 4503599627370496.0) return x;
    double t = floor(ax);
    if (ax - t >= 0.5) t += 1.0;
    return qjs_copysign(t, x);
}

long lrint(double x) {
#if defined(__x86_64__)
    long r;
    __asm__("cvtsd2si %1, %0" : "=r"(r) : "x"(x));
    return r;
#elif defined(__aarch64__)
    long r;
    __asm__("fcvtns %0, %d1" : "=r"(r) : "w"(x));
    return r;
#endif
}

double modf(double x, double *iptr) {
    if (qjs_isnan(x)) { *iptr = x; return x; }
    if (qjs_isinf(x)) { *iptr = x; return qjs_copysign(0.0, x); }
    double t = trunc(x);
    *iptr = t;
    double r = x - t;
    return r == 0.0 ? qjs_copysign(0.0, x) : r;
}

double scalbn(double x, int n) {
    if (n > 1023) {
        x *= 0x1p1023;
        n -= 1023;
        if (n > 1023) { x *= 0x1p1023; n -= 1023; if (n > 1023) n = 1023; }
    } else if (n < -1022) {
        x *= 0x1p-1022 * 0x1p53;
        n += 1022 - 53;
        if (n < -1022) { x *= 0x1p-1022 * 0x1p53; n += 1022 - 53; if (n < -1022) n = -1022; }
    }
    return x * qjs_u2d((uint64_t)(n + 1023) << 52);
}

double frexp(double x, int *e) {
    uint64_t u = qjs_d2u(x);
    int ee = (int)((u >> 52) & 0x7ff);
    if (ee == 0) {
        if (x == 0.0) { *e = 0; return x; }
        x = frexp(x * 0x1p64, e);
        *e -= 64;
        return x;
    }
    if (ee == 0x7ff) { *e = 0; return x; }
    *e = ee - 1022;
    u = (u & 0x800fffffffffffffULL) | 0x3fe0000000000000ULL;
    return qjs_u2d(u);
}

double fmod(double x, double y) {
    uint64_t ux = qjs_d2u(x), uy = qjs_d2u(y);
    int ex = (int)((ux >> 52) & 0x7ff), ey = (int)((uy >> 52) & 0x7ff);
    uint64_t sx = ux & 0x8000000000000000ULL;
    if ((uy << 1) == 0 || qjs_isnan(y) || ex == 0x7ff) return (x * y) / (x * y);
    if ((ux << 1) <= (uy << 1)) {
        if ((ux << 1) == (uy << 1)) return qjs_u2d(sx);
        return x;
    }
    uint64_t mx, my;
    if (ex == 0) {
        uint64_t i = ux << 12;
        while (!(i >> 63)) { ex--; i <<= 1; }
        mx = i >> 11;
    } else {
        mx = (ux & 0xfffffffffffffULL) | (1ULL << 52);
    }
    if (ey == 0) {
        uint64_t i = uy << 12;
        while (!(i >> 63)) { ey--; i <<= 1; }
        my = i >> 11;
    } else {
        my = (uy & 0xfffffffffffffULL) | (1ULL << 52);
    }
    while (ex > ey) {
        if (mx >= my) mx -= my;
        mx <<= 1;
        ex--;
    }
    if (mx >= my) mx -= my;
    if (mx == 0) return qjs_u2d(sx);
    while (!(mx >> 52)) { mx <<= 1; ex--; }
    if (ex > 0) {
        return qjs_u2d(sx | ((uint64_t)ex << 52) | (mx & 0xfffffffffffffULL));
    }
    return qjs_u2d(sx | (mx >> (1 - ex)));
}

double hypot(double x, double y) {
    if (qjs_isinf(x) || qjs_isinf(y)) return qjs_u2d(0x7ff0000000000000ULL);
    if (qjs_isnan(x) || qjs_isnan(y)) return x + y;
    x = qjs_fabs(x); y = qjs_fabs(y);
    if (x < y) { double t = x; x = y; y = t; }
    if (x == 0.0) return 0.0;
    double r = y / x;
    return x * sqrt(1.0 + r * r);
}

double cbrt(double x) {
    if (x == 0.0 || qjs_isnan(x) || qjs_isinf(x)) return x;
    int e = 0;
    double ax = frexp(qjs_fabs(x), &e);
    int r = e % 3;
    if (r < 0) { r += 3; e -= 3; }
    int q = e / 3;
    ax = scalbn(ax, r); /* in [0.5, 4.0) */
    double y = 0.525 + 0.5 * ax;
    for (int i = 0; i < 6; i++) y = (2.0 * y + ax / (y * y)) / 3.0;
    return qjs_copysign(scalbn(y, q), x);
}

double exp(double x) {
    if (qjs_isnan(x)) return x;
    if (x > 709.782712893384) return qjs_u2d(0x7ff0000000000000ULL);
    if (x < -745.1332191019412) return 0.0;
    const double INV_LN2 = 1.44269504088896340736;
    const double LN2_HI  = 0x1.62e42fef00000p-1; /* exact 32-bit upper part */
    const double LN2_LO  = 0x1.473de6af278edp-34;
    double dk = floor(x * INV_LN2 + 0.5);
    int k = (int)dk;
    double r = (x - dk * LN2_HI) - dk * LN2_LO;
    /* Taylor degree 13 on |r| <= ln(2)/2: < 0.05 ULP */
    double p = 1.0 + r * (1.0 + r * (0.5 + r * (1.0/6.0 + r * (1.0/24.0 + r * (1.0/120.0 +
               r * (1.0/720.0 + r * (1.0/5040.0 + r * (1.0/40320.0 + r * (1.0/362880.0 +
               r * (1.0/3628800.0 + r * (1.0/39916800.0 + r * (1.0/479001600.0 +
               r * (1.0/6227020800.0)))))))))))));
    return scalbn(p, k);
}

double expm1(double x) {
    if (qjs_isnan(x)) return x;
    if (x == 0.0) return x;
    if (qjs_fabs(x) < 0.5) {
        double r = x;
        /* Degree 16 on |x| < 0.5: 0.5^17/17! < 2e-20 */
        return r * (1.0 + r * (0.5 + r * (1.0/6.0 + r * (1.0/24.0 + r * (1.0/120.0 +
               r * (1.0/720.0 + r * (1.0/5040.0 + r * (1.0/40320.0 + r * (1.0/362880.0 +
               r * (1.0/3628800.0 + r * (1.0/39916800.0 + r * (1.0/479001600.0 +
               r * (1.0/6227020800.0 + r * (1.0/87178291200.0 + r * (1.0/1307674368000.0 +
               r * (1.0/20922789888000.0))))))))))))))));
    }
    return exp(x) - 1.0;
}

double log(double x) {
    if (qjs_isnan(x) || x < 0.0) return (x - x) / 0.0;
    if (x == 0.0) return qjs_u2d(0xfff0000000000000ULL);
    if (qjs_isinf(x)) return x;
    int e = 0;
    double m = frexp(x, &e);
    if (m < 0.70710678118654752440) { m *= 2.0; e -= 1; }
    double f = m - 1.0;
    double s = f / (2.0 + f);
    double z = s * s;
    /* 2*s * (1 + z/3 + z^2/5 + ... + z^8/17) on |s| <= 0.1716: < 0.5 ULP */
    double p = z * (1.0/3.0 + z * (1.0/5.0 + z * (1.0/7.0 + z * (1.0/9.0 + z * (1.0/11.0 +
               z * (1.0/13.0 + z * (1.0/15.0 + z * (1.0/17.0 + z * (1.0/19.0 +
               z * (1.0/21.0 + z * (1.0/23.0)))))))))));
    double r = 2.0 * s * (1.0 + p);
    const double LN2_HI = 0.693147180369123816490;
    const double LN2_LO = 1.90821492927058770002e-10;
    return (double)e * LN2_HI + (r + (double)e * LN2_LO);
}

double log1p(double x) {
    if (qjs_isnan(x) || x < -1.0) return (x - x) / 0.0;
    if (x == -1.0) return qjs_u2d(0xfff0000000000000ULL);
    if (qjs_isinf(x) || x == 0.0) return x;
    if (qjs_fabs(x) < 0.25) {
        double s = x / (2.0 + x);
        double z = s * s;
        double p = z * (1.0/3.0 + z * (1.0/5.0 + z * (1.0/7.0 + z * (1.0/9.0 + z * (1.0/11.0 +
                   z * (1.0/13.0 + z * (1.0/15.0 + z * (1.0/17.0 + z * (1.0/19.0 +
                   z * (1.0/21.0 + z * (1.0/23.0)))))))))));
        return 2.0 * s * (1.0 + p);
    }
    double u = 1.0 + x;
    return log(u) - ((u - 1.0) - x) / u;
}

double log2(double x) {
    if (qjs_isnan(x) || x < 0.0) return (x - x) / 0.0;
    if (x == 0.0) return qjs_u2d(0xfff0000000000000ULL);
    if (qjs_isinf(x)) return x;
    int e = 0;
    double m = frexp(x, &e);
    if (m < 0.70710678118654752440) { m *= 2.0; e -= 1; }
    return (double)e + log(m) * 1.44269504088896340736;
}

double log10(double x) {
    if (qjs_isnan(x) || x < 0.0) return (x - x) / 0.0;
    if (x == 0.0) return qjs_u2d(0xfff0000000000000ULL);
    if (qjs_isinf(x)) return x;
    int e = 0;
    double m = frexp(x, &e);
    if (m < 0.70710678118654752440) { m *= 2.0; e -= 1; }
    const double LOG10_2_HI = 0.301029995663611771306; /* upper 32 bits of log10(2) */
    const double LOG10_2_LO = 3.69423907715893078616e-13;
    return (double)e * LOG10_2_HI + (log(m) * 0.434294481903251827651 + (double)e * LOG10_2_LO);
}

static void qjs_dd_split(double a, double *hi, double *lo) {
    double c = 134217729.0 * a; /* 2^27 + 1 */
    *hi = c - (c - a);
    *lo = a - *hi;
}

static void qjs_dd_mul(double a, double b, double *hi, double *lo) {
    double ah, al, bh, bl;
    qjs_dd_split(a, &ah, &al);
    qjs_dd_split(b, &bh, &bl);
    *hi = a * b;
    *lo = (((ah * bh - *hi) + ah * bl) + al * bh) + al * bl;
}

double pow(double x, double y) {
    if (y == 0.0) return 1.0;
    if (qjs_isnan(y)) return y;
    if (qjs_isnan(x)) return x;
    if (y == 1.0) return x;
    if (x == 1.0) return 1.0;
    double ay = qjs_fabs(y);
    int y_int = !qjs_isinf(y) && (ay >= 9007199254740992.0 || floor(y) == y);
    int y_odd = y_int && ay < 9007199254740992.0 && (fmod(ay, 2.0) == 1.0);
    if (qjs_isinf(y)) {
        double ax = qjs_fabs(x);
        if (ax == 1.0) return qjs_u2d(0x7ff8000000000000ULL); /* ECMA-262: NaN */
        if ((ax > 1.0) == (y > 0.0)) return qjs_u2d(0x7ff0000000000000ULL);
        return 0.0;
    }
    if (qjs_isinf(x)) {
        if (x > 0.0) return y > 0.0 ? x : 0.0;
        double mag = y > 0.0 ? qjs_u2d(0x7ff0000000000000ULL) : 0.0;
        return y_odd ? -mag : mag;
    }
    if (x == 0.0) {
        int neg = (qjs_d2u(x) >> 63) != 0;
        double mag = y > 0.0 ? 0.0 : qjs_u2d(0x7ff0000000000000ULL);
        return (neg && y_odd) ? -mag : mag;
    }
    int neg_res = 0;
    if (x < 0.0) {
        if (!y_int) return qjs_u2d(0x7ff8000000000000ULL);
        x = -x;
        neg_res = y_odd;
    }
    if (x == 1.0) return neg_res ? -1.0 : 1.0;
    if (y_int && ay <= 64.0) {
        uint64_t n = (uint64_t)ay;
        double acc = 1.0, b = x;
        while (n > 0) {
            if (n & 1) acc *= b;
            n >>= 1;
            if (n) b *= b;
        }
        double res = y < 0.0 ? (1.0 / acc) : acc;
        return neg_res ? -res : res;
    }
    /* Double-double log2(x) * y -> exp2 for <= 2 ULP accuracy across full range */
    int e = 0;
    double m = frexp(x, &e);
    if (m < 0.70710678118654752440) { m *= 2.0; e -= 1; }
    double f = m - 1.0;
    double s = f / (2.0 + f);
    /* Exact error of s = f / (2 + f) via double-double */
    double s_hi = qjs_u2d(qjs_d2u(s) & 0xfffffffff8000000ULL);
    double sh_h, sh_l;
    qjs_dd_mul(s_hi, 2.0 + f, &sh_h, &sh_l);
    double s_lo = ((f - sh_h) - sh_l) / (2.0 + f);
    double z = s * s;
    double p = z * (1.0/3.0 + z * (1.0/5.0 + z * (1.0/7.0 + z * (1.0/9.0 + z * (1.0/11.0 +
               z * (1.0/13.0 + z * (1.0/15.0 + z * (1.0/17.0 + z * (1.0/19.0 +
               z * (1.0/21.0 + z * (1.0/23.0)))))))))));
    /* ln(m) = lm_hi + lm_lo */
    double lm_hi = 2.0 * s_hi;
    double lm_lo = 2.0 * s_lo + 2.0 * s * p;
    double t1 = lm_hi + lm_lo;
    double t2 = (lm_hi - t1) + lm_lo;
    /* log2(m) = ln(m) * INV_LN2 in double-double */
    const double IVLN2_HI = 0x1.7154765000000p+0; /* 28 bits */
    const double IVLN2_LO = 0x1.5c17f0bbbe880p-31;
    double qh, ql;
    qjs_dd_mul(t1, IVLN2_HI, &qh, &ql);
    ql += t1 * IVLN2_LO + t2 * 1.44269504088896340736;
    /* log2(x) = e + qh + ql */
    double l2_hi = (double)e + qh;
    double l2_lo = ((double)e - l2_hi) + qh + ql;
    if (qjs_fabs(qh) > qjs_fabs((double)e)) l2_lo = (qh - l2_hi) + (double)e + ql;
    /* Quick overflow / underflow check before double-double multiply */
    double est = l2_hi * y;
    if (est > 1026.0) return neg_res ? qjs_u2d(0xfff0000000000000ULL) : qjs_u2d(0x7ff0000000000000ULL);
    if (est < -1077.0) return neg_res ? -0.0 : 0.0;
    double ph, pl;
    qjs_dd_mul(l2_hi, y, &ph, &pl);
    pl += l2_lo * y;
    double dk = floor(ph + 0.5);
    int k = (int)dk;
    double frac = (ph - dk) + pl;
    const double LN2_HI = 0x1.62e42fef00000p-1;
    const double LN2_LO = 0x1.473de6af278edp-34;
    double r = frac * LN2_HI + frac * LN2_LO;
    double ep = 1.0 + r * (1.0 + r * (0.5 + r * (1.0/6.0 + r * (1.0/24.0 + r * (1.0/120.0 +
                r * (1.0/720.0 + r * (1.0/5040.0 + r * (1.0/40320.0 + r * (1.0/362880.0 +
                r * (1.0/3628800.0 + r * (1.0/39916800.0 + r * (1.0/479001600.0 +
                r * (1.0/6227020800.0)))))))))))));
    double res = scalbn(ep, k);
    return neg_res ? -res : res;
}

static void qjs_rem_pio2(double x, int *q_out, double *r_out) {
    double ax = qjs_fabs(x);
    if (ax <= 1048576.0) {
        const double INV_PIO2 = 0.63661977236758134308;
        const double PIO2_1   = 0x1.921fb50000000p+0;  /* 24 bits exact */
        const double PIO2_2   = 0x1.110b460000000p-26; /* 24 bits exact */
        const double PIO2_3   = 0x1.1a62633145c07p-54; /* 53 bits */
        double dn = floor(x * INV_PIO2 + 0.5);
        int64_t n = (int64_t)dn;
        *q_out = (int)(n & 3);
        *r_out = ((x - dn * PIO2_1) - dn * PIO2_2) - dn * PIO2_3;
        return;
    }
    /* Payne-Hanek with 2 leading zero words so bit_pos = e + 62 >= 0 for all ax > 2^20 */
    static const uint32_t two_over_pi[42] = {
        0x00000000, 0x00000000,
        0xA2F9836E, 0x4E441529, 0xFC2757D1, 0xF534DDC0,
        0xDB629599, 0x3C439041, 0xFE5163AB, 0xDEBBC561,
        0xB7246E3A, 0x424DD2E0, 0x06492EEA, 0x09D1921C,
        0xFE1DEB1C, 0xB129A73E, 0xE88235F5, 0x2EBB4484,
        0xE99C7026, 0xB45F7E41, 0x3991D639, 0x835339F4,
        0x9C845F8B, 0xBDF9283B, 0x1FF897FF, 0xDE05980F,
        0xEF2F118B, 0x5A0A6D1F, 0x6D367ECF, 0x27CB09B7,
        0x4F463F66, 0x9E5FEA2D, 0x7527BAC7, 0xEBE5F17B,
        0x3D0739F7, 0x8A5292EA, 0x6BFB5FB1, 0x1F8D5D08,
        0x56033046, 0xFC7B6BAB, 0xF0CFBC20, 0x9AF4361D
    };
    uint64_t ux = qjs_d2u(ax);
    int e = (int)((ux >> 52) & 0x7ff) - 1023 - 52;
    uint64_t m = (ux & 0xfffffffffffffULL) | (1ULL << 52);
    int bit_pos = e + 62; /* >= 30 since ax > 2^20 => e >= -32 */
    int w0 = bit_pos >> 5;
    int shift = bit_pos & 31;
    uint32_t c[5];
    for (int i = 0; i < 5; i++) {
        uint64_t hi = (w0 + i < 42) ? two_over_pi[w0 + i] : 0;
        uint64_t lo = (w0 + i + 1 < 42) ? two_over_pi[w0 + i + 1] : 0;
        c[i] = shift ? (uint32_t)(((hi << shift) | (lo >> (32 - shift))) & 0xffffffffU) : (uint32_t)hi;
    }
    unsigned __int128 p4 = (unsigned __int128)m * c[4];
    unsigned __int128 p3 = (unsigned __int128)m * c[3] + (p4 >> 32);
    unsigned __int128 p2 = (unsigned __int128)m * c[2] + (p3 >> 32);
    unsigned __int128 p1 = (unsigned __int128)m * c[1] + (p2 >> 32);
    unsigned __int128 p0 = (unsigned __int128)m * c[0] + (p1 >> 32);
    uint64_t q_bits = (uint64_t)(p0 >> 30);
    uint64_t frac_hi = (((uint64_t)p0 & 0x3fffffffULL) << 34)
                     | (((uint64_t)(uint32_t)p1) << 2)
                     | (((uint64_t)(uint32_t)p2) >> 30);
    uint64_t frac_lo = ((((uint64_t)(uint32_t)p2) & 0x3fffffffULL) << 34)
                     | (((uint64_t)(uint32_t)p3) << 2)
                     | (((uint64_t)(uint32_t)p4) >> 30);
    int q = (int)(q_bits & 3);
    int neg_frac = 0;
    if (frac_hi & (1ULL << 63)) {
        q = (q + 1) & 3;
        frac_lo = ~frac_lo + 1;
        frac_hi = ~frac_hi + (frac_lo == 0 ? 1 : 0);
        neg_frac = 1;
    }
    double f = (double)frac_hi * 0x1p-64 + (double)frac_lo * 0x1p-128;
    const double PIO2_HI = 1.57079632679489655800;
    const double PIO2_LO = 6.12323399573676588613e-17;
    double r = f * PIO2_HI + f * PIO2_LO;
    if (neg_frac) r = -r;
    if (x < 0.0) {
        q = (-q) & 3;
        r = -r;
    }
    *q_out = q;
    *r_out = r;
}

static double qjs_sin_kern(double x) {
    double z = x * x;
    return x * (1.0 + z * (-1.0/6.0 + z * (1.0/120.0 + z * (-1.0/5040.0 + z * (1.0/362880.0 +
           z * (-1.0/39916800.0 + z * (1.0/6227020800.0 - z * (1.0/1307674368000.0))))))));
}

static double qjs_cos_kern(double x) {
    double z = x * x;
    return 1.0 + z * (-0.5 + z * (1.0/24.0 + z * (-1.0/720.0 + z * (1.0/40320.0 +
           z * (-1.0/3628800.0 + z * (1.0/479001600.0 - z * (1.0/87178291200.0)))))));
}

double sin(double x) {
    if (qjs_isnan(x) || qjs_isinf(x)) return (x - x) / 0.0;
    if (x == 0.0) return x;
    int q = 0; double r = 0.0;
    qjs_rem_pio2(x, &q, &r);
    if (q == 0) return qjs_sin_kern(r);
    if (q == 1) return qjs_cos_kern(r);
    if (q == 2) return -qjs_sin_kern(r);
    return -qjs_cos_kern(r);
}

double cos(double x) {
    if (qjs_isnan(x) || qjs_isinf(x)) return (x - x) / 0.0;
    if (x == 0.0) return 1.0;
    int q = 0; double r = 0.0;
    qjs_rem_pio2(x, &q, &r);
    if (q == 0) return qjs_cos_kern(r);
    if (q == 1) return -qjs_sin_kern(r);
    if (q == 2) return -qjs_cos_kern(r);
    return qjs_sin_kern(r);
}

double tan(double x) {
    if (qjs_isnan(x) || qjs_isinf(x)) return (x - x) / 0.0;
    if (x == 0.0) return x;
    int q = 0; double r = 0.0;
    qjs_rem_pio2(x, &q, &r);
    double s = qjs_sin_kern(r), c = qjs_cos_kern(r);
    return (q & 1) ? (-c / s) : (s / c);
}

double atan(double x) {
    if (qjs_isnan(x) || x == 0.0) return x;
    int neg = x < 0.0;
    double ax = neg ? -x : x;
    if (qjs_isinf(ax)) return neg ? -1.57079632679489655800 : 1.57079632679489655800;
    /* Exact-binary interval reduction -> |t| <= 0.26 everywhere -> <= 1 ULP */
    double base_hi = 0.0, base_lo = 0.0, t = ax;
    if (ax >= 4.0) {
        base_hi = 1.57079632679489655800; /* atan(inf) */
        base_lo = 6.12323399573676588613e-17;
        t = -1.0 / ax;
    } else if (ax >= 2.0) {
        base_hi = 1.19028994968253173220; /* atan(2.5) */
        base_lo = 5.42101086242752217004e-17;
        t = (2.0 * ax - 5.0) / (2.0 + 5.0 * ax);
    } else if (ax >= 1.25) {
        base_hi = 9.82793723247329054082e-01; /* atan(1.5) */
        base_lo = 1.39033110312309984516e-17;
        t = (2.0 * ax - 3.0) / (2.0 + 3.0 * ax);
    } else if (ax >= 0.75) {
        base_hi = 7.85398163397448278999e-01; /* atan(1.0) */
        base_lo = 3.06161699786838301793e-17;
        t = (ax - 1.0) / (ax + 1.0);
    } else if (ax >= 0.375) {
        base_hi = 4.63647609000806093515e-01; /* atan(0.5) */
        base_lo = 2.26987774529616870924e-17;
        t = (2.0 * ax - 1.0) / (2.0 + ax);
    } else if (ax >= 0.25) {
        base_hi = 2.44978663126864143778e-01; /* atan(0.25) */
        base_lo = 1.06417316430187166586e-17;
        t = (4.0 * ax - 1.0) / (4.0 + ax);
    }
    double z = t * t;
    double p = z * (-1.0/3.0 + z * (1.0/5.0 + z * (-1.0/7.0 + z * (1.0/9.0 +
               z * (-1.0/11.0 + z * (1.0/13.0 + z * (-1.0/15.0 + z * (1.0/17.0 +
               z * (-1.0/19.0 + z * (1.0/21.0 + z * (-1.0/23.0 + z * (1.0/25.0 - z * (1.0/27.0)))))))))))));
    double res = base_hi + (t + (t * p + base_lo));
    return neg ? -res : res;
}

double atan2(double y, double x) {
    if (qjs_isnan(x) || qjs_isnan(y)) return x + y;
    const double PI   = 3.14159265358979323846;
    const double PIO2 = 1.57079632679489661923;
    const double PIO4 = 0.78539816339744830962;
    int sy = (qjs_d2u(y) >> 63) != 0;
    int sx = (qjs_d2u(x) >> 63) != 0;
    if (qjs_isinf(y)) {
        if (qjs_isinf(x)) return sy ? (sx ? -3.0*PIO4 : -PIO4) : (sx ? 3.0*PIO4 : PIO4);
        return sy ? -PIO2 : PIO2;
    }
    if (qjs_isinf(x)) return sx ? (sy ? -PI : PI) : (sy ? -0.0 : 0.0);
    if (y == 0.0) return sx ? (sy ? -PI : PI) : y;
    if (x == 0.0) return sy ? -PIO2 : PIO2;
    double r = atan(y / x);
    if (x < 0.0) return sy ? (r - PI) : (r + PI);
    return r;
}

double asin(double x) {
    if (qjs_isnan(x) || qjs_fabs(x) > 1.0) return (x - x) / 0.0;
    if (x == 0.0) return x;
    if (x == 1.0) return 1.57079632679489661923;
    if (x == -1.0) return -1.57079632679489661923;
    return atan2(x, sqrt((1.0 - x) * (1.0 + x)));
}

double acos(double x) {
    if (qjs_isnan(x) || qjs_fabs(x) > 1.0) return (x - x) / 0.0;
    if (x == 1.0) return 0.0;
    if (x == -1.0) return 3.14159265358979323846;
    return atan2(sqrt((1.0 - x) * (1.0 + x)), x);
}

double sinh(double x) {
    if (qjs_isnan(x) || qjs_isinf(x) || x == 0.0) return x;
    double ax = qjs_fabs(x);
    if (ax < 22.0) {
        double t = expm1(ax);
        double r = 0.5 * (t + t / (t + 1.0));
        return qjs_copysign(r, x);
    }
    double h = exp(0.5 * ax);
    return qjs_copysign(0.5 * h * h, x);
}

double cosh(double x) {
    if (qjs_isnan(x)) return x;
    double ax = qjs_fabs(x);
    if (qjs_isinf(ax)) return ax;
    if (ax < 22.0) {
        double t = exp(ax);
        return 0.5 * (t + 1.0 / t);
    }
    double h = exp(0.5 * ax);
    return 0.5 * h * h;
}

double tanh(double x) {
    if (qjs_isnan(x) || x == 0.0) return x;
    double ax = qjs_fabs(x);
    if (ax > 22.0) return qjs_copysign(1.0, x);
    double t = expm1(2.0 * ax);
    return qjs_copysign(t / (t + 2.0), x);
}

double asinh(double x) {
    if (qjs_isnan(x) || qjs_isinf(x) || x == 0.0) return x;
    double ax = qjs_fabs(x);
    double r;
    if (ax > 0x1p28) r = log(ax) + 0.69314718055994530942;
    else if (ax > 2.0) r = log(2.0 * ax + 1.0 / (ax + sqrt(ax * ax + 1.0)));
    else r = log1p(ax + ax * ax / (1.0 + sqrt(1.0 + ax * ax)));
    return qjs_copysign(r, x);
}

double acosh(double x) {
    if (qjs_isnan(x) || x < 1.0) return (x - x) / 0.0;
    if (qjs_isinf(x)) return x;
    if (x > 0x1p28) return log(x) + 0.69314718055994530942;
    if (x > 2.0) return log(2.0 * x - 1.0 / (x + sqrt(x * x - 1.0)));
    double t = x - 1.0;
    return log1p(t + sqrt(2.0 * t + t * t));
}

double atanh(double x) {
    if (qjs_isnan(x) || qjs_fabs(x) > 1.0) return (x - x) / 0.0;
    if (x == 0.0) return x;
    if (qjs_fabs(x) == 1.0) return qjs_copysign(qjs_u2d(0x7ff0000000000000ULL), x);
    double ax = qjs_fabs(x);
    double r = 0.5 * log1p(2.0 * ax / (1.0 - ax));
    return qjs_copysign(r, x);
}

#endif
