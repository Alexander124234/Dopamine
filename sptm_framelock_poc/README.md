# SPTM Frame-Lock PoC v1.11

Standalone research PoC for the SPTM per-FTE lock acquire-ordering bug fixed in
iOS/iPadOS 27.4 beta (`cash` -> `casah` in `frame_acquire`,
`iommu_set_page_pinned_state`, `sptm_map_table`, `sptm_unmap_table`,
`sptm_configure_shared_region`, `sptm_set_shared_region`).

This directory is intentionally independent of Dopamine's Terminus exploit
integration. A separate standalone app lives in `app/`; build it from the repo
root with:

```sh
sh sptm_framelock_poc/app/build_ipa.sh
```

The script compiles the app against the Terminus sources already vendored in
`Application/Dopamine/Exploits/Terminus`, without modifying or linking the
Dopamine app itself. It produces `sptm_framelock_poc/SPTMPoc.ipa`.

Key changes in this build:
- Defaults enable the DEBUG_RACE path (`SPTM_FRAMELOCK_DEBUG_RACE=1`,
  `SPTM_FRAMELOCK_PROBE_ONLY=0`).
- Debug-flagged shared file mapping setup (`fl_krw_setup_debug_race`) always
  runs when Terminus KRW is available, even if probes are skipped.
- GPU pin/unpin workers race against CPU pwrite/refault on the same
  XNU_USER_DEBUG frames after Terminus is deinitialized (carrier-safe).
- Build flags force the race mode and keep XPF/FTE telemetry disabled for the
  minimal app.

Previous findings remain: KRW can set `vme_xnu_user_debug` (bit 23) so faults
enter XNU_USER_DEBUG; `pwrite()` retypes the same frame to XNU_DEFAULT.
