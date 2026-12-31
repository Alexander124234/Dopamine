//
//  sptm_framelock_poc.h
//
//  Stress/race PoC for the SPTM per-frame lock acquire-ordering bug that
//  was live in iOS 27.2 (and 27.3/27.3.1) and fixed in iOS 27.4 beta
//  (SPTM 820.80.2: frame-lock CAS cash -> casah + post-lock frame->type
//  reload/bounds check).
//

#ifndef sptm_framelock_poc_h
#define sptm_framelock_poc_h

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*sptm_fl_log_cb)(const char *message);

/// Runs the multi-threaded frame-lock race stress harness for `seconds`.
/// Returns the number of observed consistency anomalies (0 = none observed).
int sptm_framelock_poc_run(sptm_fl_log_cb logger, int seconds);

/// Fork cross-pmap helper processes (must be called before Terminus init so
/// they do not inherit active carrier descriptors). Helpers wait for the PoC
/// start flag and hammer the signed __TEXT page / leaf twigs from separate
/// pmaps concurrently with the parent workers.
int sptm_framelock_poc_prepare_helpers(void);

/// Entry point for a spawned self-helper process (argv[1] == "--sptm-helper").
int sptm_framelock_poc_helper_child(const char *shm_path, int index);

/// Stop and reap helper processes, then release their shared control page.
void sptm_framelock_poc_cleanup_helpers(void);

#ifdef __cplusplus
}
#endif

#endif /* sptm_framelock_poc_h */
