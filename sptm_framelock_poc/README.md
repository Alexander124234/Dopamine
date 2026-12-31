# SPTM Frame-Lock PoC v20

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

Key v20 findings:
- Frame table values sampled through KRW: `0x0b` = XNU_DEFAULT, `0x0e` =
  XNU_USER_EXEC, `0x0f` = XNU_USER_DEBUG, `0x14` = XNU_PAGE_TABLE.
- Signed `__TEXT` RX/RW read faults stay XNU_USER_EXEC (no EXEC->DEFAULT
  retype) because XNU strips VM_PROT_WRITE on read faults.
- KRW can set `vme_xnu_user_debug` (bit 23 in iOS 27
  `vm_map_entry.flags` at +0x38) on our own mapping. A debug-flagged fault
  enters XNU_USER_DEBUG; `pwrite()` of the same bytes to the backing file
  triggers `pmap_disconnect_options(... PMAP_OPTIONS_RETYPE)` and retypes the
  same physical frame back to XNU_DEFAULT.
- v20 sets up a shared debug-flagged 8-page file mapping and races fault
  workers against `pwrite()` workers on the same frames. It performs KRW
  probes/setup, then deinitializes Terminus before the race (carrier-safe) in
  the minimal app build.
- Fork is blocked by the app sandbox (`EPERM`), so cross-pmap helper processes
  are not available in this setup.
