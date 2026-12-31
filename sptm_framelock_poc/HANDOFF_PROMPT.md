# Handoff prompt: SPTM frame-lock PoC continuation

You are helping continue research on the SPTM per-frame-lock memory-ordering bug
on iPadOS 27.2.1 (`iPad19,1`, build `24B8156`, SPTM `820.40.24`). The user wants
a real working trigger (eventually a jailbreak path), not just a stress oracle.

## Hard constraints

- Keep this PoC **separate from the Dopamine app and Terminus exploit
  integration**. Do not wire it into `Application/Dopamine/Exploits/Terminus/`
  or alter the Dopamine app UX/flow.
- Do not modify the original local `lara-terminus` checkout (if present on the machine).
- The PoC under `sptm_framelock_poc/` is a standalone app/research source. The
  build script may compile against Terminus sources vendored inside this
  Dopamine repo, but must not link the PoC into Dopamine itself.
- Be cautious with kernel panics: a crash while Terminus's socket carrier is
  active can panic the kernel in `sbflush` (`uipc_socket2.c`) because the
  carrier's forged receive queue is still installed. That is NOT an SPTM
  result. In the standalone minimal app, Terminus is deinitialized before the
  long race (`SPTM_FRAMELOCK_KEEP_TERMINUS=0`, default) to avoid this.

## Current code and build

- `sptm_framelock_poc/sptm_framelock_poc.{h,m}`: standalone v20 PoC source.
- `sptm_framelock_poc/app/{main.m,Info.plist,build_ipa.sh}`: minimal separate
  app. Build with:
  ```sh
  sh sptm_framelock_poc/app/build_ipa.sh
  ```
  It compiles against `Application/Dopamine/Exploits/Terminus` sources and
  produces `sptm_framelock_poc/SPTMPoc.ipa` (bundle id `com.roooot.lara`,
  display name `SPTM PoC`). This separate build has XPF disabled
  (`SPTM_FRAMELOCK_HAVE_XPF=0`) and probes skipped
  (`SPTM_FRAMELOCK_SKIP_PROBES=1`), so FTE telemetry is disabled there.
- The separate app in this repo has XPF/FTE telemetry disabled so it needs no
  external binaries or SPTM image. An XPF-enabled variant with FTE type
  telemetry was used during research (with a bundled `sptm.t8160.im4p` and the
  XPF/choma libraries); if that variant is not present on the current machine,
  use the generic setup in this repo and reconstruct XPF telemetry only for
  setup-time verification. The v20 fault/pwrite race itself does not require
  XPF or FTE telemetry.
- Test target: `iPad19,1` / 27.2.1 / `24B8156`. If a device is connected,
  find its UDID with `idevice_id -l` (or `ipsw idev list`) and pull panic
  logs with `ipsw idev -u <udid> crash pull -o <dir>` or
  `idevicecrashreport -u <udid> -p <dir>`.

## Key technical findings

Confirmed from SPTM binaries (27.2.1 vs 27.4 beta `820.80.2`) the fix changes
six `cash` -> `casah` sites: `frame_acquire`, `iommu_set_page_pinned_state`,
`SPTM_FUNCTIONID_MAP_TABLE` (`validate_tte`), `SPTM_FUNCTIONID_UNMAP_TABLE`,
`SPTM_FUNCTIONID_CONFIGURE_SHAREDREGION`, `SPTM_FUNCTIONID_SET_SHARED_REGION`.
The strongest security check is `validate_tte` using stale `frame->type` for
type-class and allowed-mapping-transition bitmap checks.

Frame-type values (from SPTM string table): `0x0b`=XNU_DEFAULT,
`0x0e`=XNU_USER_EXEC, `0x0f`=XNU_USER_DEBUG, `0x10`=XNU_USER_JIT,
`0x11`=XNU_USER_TPRO, `0x14`=XNU_PAGE_TABLE.

FTE telemetry via Terminus KRW works when XPF can resolve
`kernelSymbol.libsptm_frame_table` and `kernelSymbol.vm_first_phys` from the
cached exact-build kernelcache:
- cached kernelcache needs LZFSE (`bvx`) decompression if wrapped, and its
  arm64e.x1 cpusubtype (`0xC000000C`) patched to `2` for XPF slice matching;
- SPTM Mach-O is wrapped as IM4P (see `terminus_ipa/sptm.t8160.im4p`);
- formula: `FTE = *(frame_table) + ((pa - vm_first_phys) >> 14) * 16`;
  `type` is at FTE+2, flags at +3, lock at +0;
- the frame-table pointer is a PAPT aperture alias (`0xfffffdf...`) and must be
  kept raw, not pointer-normalized.

Observed problems with earlier triggers:
- Signed `__TEXT` RX/RW read-fault workers stay at `XNU_USER_EXEC`; read faults
  have `VM_PROT_WRITE` stripped by XNU so no `EXEC <-> DEFAULT` retype occurs.
- `MAP_JIT` fails `EPERM` (no JIT entitlement); `MAP_TPRO` with anon/file fails
  `EINVAL`; copied executable RX mapping fails `EPERM`; `VM_PROT_COPY` on
  signed RX copies to a new physical page rather than retyping the original.
- `fork()` is denied by the app sandbox (`EPERM`), so cross-pmap helper
  processes are not available.
- `pwrite()` same bytes to a non-code-signed file page mapped with
  `vme_xnu_user_debug` did trigger a real same-frame retype in v18 probe:
  `debug-fault-a` 0x0f(XNU_USER_DEBUG) -> `pwrite` -> mapping B same PA
  0x0b(XNU_DEFAULT).
- v19 added fault+pwrite+debug-GPU race but panicked in `sbflush` because the
  app exited/crashed while the Terminus socket carrier was still active.
- v20 removed helper fork logging, deinitializes Terminus before the race
  (`carrier-safe`), and disables the debug-GPU worker; the 30s v20 run was
  clean: `alias=1,200,244 twig=1,538,435 gpu=133,107 nocopy/reclaim=422,349
  dfault=1,609,238,478 dpwrite=1,316,934 dgpu=0 anomalies=0`. It set up an
  8-page shared temp-file mapping with `vme_xnu_user_debug` bit 23 toggled via
  KRW (entry flags `0x1004330 -> 0x1804330`), confirmed initial type
  `0x0f(XNU_USER_DEBUG)`.
- The v19 panic (`SPTMPoc` pid 923, slide `0x2db80000`, `sbflush` at
  `uipc_socket2.c:1768` with `sb` as stack `asb` in `sorflush` and `sb_mb` a
  PAPT alias) was the Terminus carrier teardown artifact, not an SPTM
  violation. Old `astral` pid 641 panic at 19:55 is unrelated (v3).

## What to do next

1. Re-enable a GPU pin/unpin worker on the same debug-flagged shared file
   mapping (MTLBuffer no-copy over the mapping + blit), while keeping Terminus
   deinitialized before the race so a crash cannot panic the carrier. Monitor
   `dfault/dpwrite/dgpu`, syslog, and whether a panic is truly SPTM-related
   (look for SPTM violation strings, `INVALID_FRAME_TYPE`, frame-lock/type
   panics) rather than `sbflush` carrier noise.
2. If clean, increase same-frame contention: more pages/mappings, more fault
   and pwrite threads, calibrated timing, maybe multiple debug-flagged file
   pages/IPC. Use FTE telemetry in the XPF-enabled external app during setup
   to verify the mapping is `XNU_USER_DEBUG` before deinit.
3. Consider targeting the page-table side: real leaf twig churn already works
   (`l3_changes`), but current `l3Types` only samples active tables as
   `XNU_PAGE_TABLE (0x14)`. Investigate `sptm_map_table` / `unmap_table` /
   `validate_tte` stale-type contention, possibly with KRW-driven page-table
   frame reuse tracking.
4. If you need more KRW visibility, the XPF-enabled external app can read FTE
   types; avoid writing page tables or SPTM FTE metadata (only our own
   `vm_map_entry` debug bit is modified in the current design).
