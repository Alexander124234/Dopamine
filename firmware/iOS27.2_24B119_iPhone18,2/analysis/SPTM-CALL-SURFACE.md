# SPTM / TXM call-surface map — iPhone18,2 (A19 Pro / T8150), iOS 27.2 (24B119)

Recon for extending the Terminus flow from A13/PPL to a real SPTM bypass. All
addresses are unslid virtual addresses in the decompressed
`sptm.t8150.release.macho` (image base `0xfffffff027004000`) unless noted.
Generated 2026-12-30 from the verified 24B119 IPSW (SHA1 `afd3b000…`).

> **Status: this is a call-surface map, not a working bypass.** The stale-translation
> bug the current `sptm_gmmu_poc.m` witnesses is **patched in this build** (see
> "The 27.2b3 fix" below). A full A19+ bypass needs a new primitive.

## Components

| Component | Identity | Base | Entry |
| --- | --- | --- | --- |
| SPTM | `sptm`, source ver **820.40.24.0.0**, arm64e `MH_EXECUTE` | `0xfffffff027004000` | `0xfffffff0270bc388` |
| TXM | **Code Signing Monitor** — `libimage4_TXM.a`, `com.apple.security.libimage4.TXMonitor`, v7.0.0 (374), SDK `iphoneos27.2.internal`, source ver 217.0.2 | `0xfffffff017004000` | `0xfffffff017084000` (`__TEXT_BOOT_EXEC`) |
| Kernel | `xnu-13432.42.3~28/RELEASE_ARM64_T8150` (same XNU as the A13 24B119 build) | — | — |

SPTM owns page-table ownership/retype; TXM owns code-signing/trust policy. Neither
is encrypted (LZFSE only). The kernel cannot edit PTEs directly — every mutation
goes through the SPTM dispatch gate below.

## Dispatch mechanism (the enforcement boundary)

- **Static registration records** live in `__DATA_CONST`, 24 bytes each, stride
  `0x18`, all offsets relative to image base:
  `+0x00 u32 name_off`, `+0x04 u32 gate_off`, `+0x08 u32 handler_off`,
  `+0x0C u32 flags` (`0x80200000` for normal endpoints), `+0x10 u32 argflag`.
- **Common dispatcher** `dispatch_cmd_handler` @ **`0xfffffff027103420`**:
  `pacibsp`; reads `currentg` / `tpidr_gl2` (per-domain state); rejects calling
  domain `>= 0x17` and command id `>= 0xf`; indexes a **runtime dispatch table**
  at base **`0xfffffff02701f818`** (per-domain stride `0x1e0`, per-command stride
  `0x20`). Runtime entry: `u8 type@0`, `u64 handler@8`, `u8@0x10`, `u64 flags@0x18`.
- **Handler pointers are PAC-signed**: the dispatcher diversifies them
  (`eor x16,…; tst x16,#0xffc0000000000000; movk …,#0xc8a2,lsl#0x30`). You cannot
  swap a handler pointer without a valid PAC — relevant to any table-overwrite idea.
- Per-domain **entry thunks** sit around `0xfffffff027104000` (the `gate_off`
  target); they adjust the command id and tail-call the common dispatcher.
- `validate_dispatch_endpoint_id` @ ~`0xfffffff027103d08`. Violation strings:
  `VIOLATION_ILLEGAL_SPTM_ENDPOINT`, `[SPTM Dispatch] Found illegal dispatch entry
  point. caller_domain… entry_point… domain… table… endpoint_id`,
  `Invalid calling domain in dispatch_cmd_handler … dispatch_cmd_id(%u)`.
- Cross-domain tables `TXM_TO_SPTM_*` and `SK_TO_SPTM_*` show TXM and the Secure
  Kernel call into SPTM (incl. `REGISTER_DISPATCH_TABLE` and `RETYPE`).

## UAT endpoint surface — the GPU / page-table path

Table @ `0xfffffff02701c0e0` (13 static handlers; full list in
`sptm-endpoint-handlers.tsv`). This is the surface IOGPU/IOUAT drives.

| Endpoint | Handler |
| --- | --- |
| `INIT_STATE` | `0xfffffff0270cb504` |
| `DESTROY_STATE` | `0xfffffff0270cb228` |
| `MAP_TABLE` | `0xfffffff0270cad88` |
| `UNMAP_TABLE` | `0xfffffff0270caa60` |
| `MAP_BEGIN` | `0xfffffff0270c9f9c` |
| `MAP_CONTINUE` | `0xfffffff0270c9dec` |
| **`PREPARE_FW_UNMAP_BEGIN`** | **`0xfffffff0270c98fc`** |
| **`PREPARE_FW_UNMAP_CONTINUE`** | **`0xfffffff0270c95d4`** |
| `UNMAP_BEGIN` | `0xfffffff0270c8620` |
| `UNMAP_CONTINUE` | `0xfffffff0270c82a4` |
| `SET_CTX_ID` | `0xfffffff0270c7acc` |
| `REMOVE_CTX_ID` | `0xfffffff0270c7838` |
| `GET_INFO` | `0xfffffff0270c7360` |
| `REVOKE_SAPT_MULTIPAGE` | trailing record, null static handler (dynamic/sentinel); worker `sptm_uat_revoke_sapt_multipage` ~`0xfffffff0270c7500` |

`PREPARE_FW_UNMAP_BEGIN/CONTINUE` is exactly the IOUAT `prepareFWUnmap` path the
PoC raced. The handler at `0xfffffff0270c98fc` is a real page-table walker
(16 KB page stride `lsl #0xe`, PTE bit manipulation) and now runs under the gate.

Other tables (handlers in the TSV): **CPUTRACE** (12), **NVME** (9),
**TXM→SPTM** (`FIXUPS_COMPLETE`, `REGISTER_DISPATCH_TABLE` @ `0xfffffff02710a90c`,
`RETYPE` @ `0xfffffff027114ca4`, `USER_ASID`), **SK→SPTM** (`REGISTER_DISPATCH_TABLE`
@ `0xfffffff02710b81c`, `RETYPE` @ `0xfffffff0270fe51c`, `PHYS_TO_TYPE`),
**HIB** (5). Each table's last record has a null static handler (dynamically
registered or a sentinel). `VIOLATION_ILLEGAL_SPTM_ENDPOINT` is a violation-name
string, not a callable endpoint.

## The 27.2b3 fix — why the current PoC dies on 24B119

The PoC comment says the bug was fixed in 27.2 beta 3 via a "UAT Dekker gate /
GMMU TLBI verification". All of it is present in this RTM binary:

- **Dekker gate**: `uat_dekkerlock_lock`, `uat_dekker_gate_lock` with panic strings
  `UAT Dekker lock acquisition timed out after %llu ns (spun for %llu cycles)` and
  `UAT Dekker gate acquisition timed out…`. Invoked from the UAT map/unmap/prepare
  handlers (call sites `0xfffffff0270c7e70`, `…c89fc`, `…c9cbc`, `…cb088`, `…cd568`).
- **GMMU TLBI verification**: `perform_gmmu_tlbi_if_needed` @ ~`0xfffffff02710b300`.
  Disassembly shows `dsb oshst; tlbi alle1osnxs; dsb oshnXS`, then a read of the
  **verification register** (`ldrb w9,[x8,#0x81]; tbz w9,#0,…`) and atomic
  completion counters (`ldaddb` over a per-domain array). Panic on
  `Failed to verify TLBI`; `Only CPU pages may need a GMMU TLBI on retype`.
- **Device-tree properties** gating the behavior: `issue-gmmu-tlbis-at-retype`,
  `verify-gmmu-tlbis-at-sync`, `gmmu-tlbi-verification-reg`,
  `gmmu-tlbi-verification-bit`, `avoid-tlbi-in-map`, `relaxed-rw-protections`.
- **Explicit rejection** of the PoC's combination:
  `dart %p (%s:%u): relaxed_rw_protections and allow_pte_remap are not supported together`.
- **SAPT permission sync**: `sapt_update_permissions_uat_unmap_sync`,
  `sapt_synchronize_permissions_update`, `uat_sync_outer_tlb_sapt_flush`,
  `sapt_update_permissions_uat_map/unmap`.

Net effect: a GPU translation can no longer outlive the invalidation — SPTM
serializes via the Dekker gate and *verifies* the GMMU TLBI completed before the
retype/unmap proceeds. The stale-translation oracle is closed.

## Key function addresses (reversing targets)

From ADRP+ADD xrefs to each function's `__func__` string (the xref sits inside the
owning function; scan back for the `pacibsp`/`bti c` prologue):

| Function | Code address(es) |
| --- | --- |
| `perform_gmmu_tlbi_if_needed` | `0xfffffff02710b37c`, `0xfffffff02710b394` |
| `uat_dekker_gate_lock` (call sites) | `0xfffffff0270c7e70`, `…c89fc`, `…c9cbc`, `…cb088`, `…cd568` |
| `uat_dekkerlock_lock` (call sites) | `0xfffffff0270c7d20`, `…c8878`, `…c9bec`, `…caf6c`, `0xfffffff02710b5f0` |
| `uat_sync_outer_tlb_sapt_flush` | `0xfffffff0270c8018`, `…c8afc`, `…c9d94`, `…cb1d0`, `0xfffffff02710b804` |
| `validate_dispatch_endpoint_id` | `0xfffffff027103d08` |
| `sptm_uat_revoke_sapt_multipage` | `0xfffffff0270c75fc`, `…c7640`, `…c76d4`, `…c7754` |
| `sptm_broadcast_tlbi` | `0xfffffff0270f2060`, `…f22f8`, `…f23ac`, `…f23d4`, `…f23ec` |
| `issue_tlbi_by_addr` | `0xfffffff0270c8228` |
| `sapt_update_permissions_uat_unmap_sync` | `0xfffffff0270c8a3c` |
| `sapt_synchronize_permissions_update` | `0xfffffff0270c7708`, `…ca860`, `…fc2b4`, `0xfffffff02710b364` |

## Kernel side (kernelcache.release.iPhone18,2)

The release KC is an `MH_FILESET` (301 entries) with per-kext symtabs stripped;
`ipsw kernel symbolsets` yields only the KPI export sets. Function names survive
as `__func__`/panic cstrings (see `kc-sptm-cstrings.txt`): `sptm_init`,
`sptm_get_page_table_refcnt`, `sptm_check_sapt_is_writable`,
`sptm_get_table_mapping_count`, `sptm_paddr_is_inflight`,
`sptm_frame_is_last_mapping`, `sptm_get_frame_type`,
`pmap_sptm_update_cache_attr_ops_collect`, `sptm_stability_hacks`. The GPU path is
IOGPU → IOUAT `prepareFWUnmap` → SPTM UAT (per the PoC); an exclave proxy endpoint
path also exists (`exclaves: xnu proxy endpoint call failed … endpoint id … scid`).

## Files

- `sptm-cstrings.txt` (2587), `txm-cstrings.txt` (741) — offset + vaddr + string
- `sptm-endpoint-handlers.tsv` — every endpoint → handler/gate/flags
- `sptm-dispatch-decoded.txt`, `sptm-dispatch-xrefs.txt` — raw record decode + xrefs
- `sptm-key-func-xrefs.txt` — gate/verify function locations
- `kc-kpi-symbolsets.txt` (KPI export sets), `kc-sptm-cstrings.txt` — kernel side
- `txm-info.plist` / `txm-info.json` — TXM identity

## Next steps toward a full bypass (honest assessment)

1. **Diff against a pre-fix SPTM.** Pull a 27.0.x / pre-27.2b3 SPTM and
   `ipsw diff` the UAT/retype region to see precisely what the gate added — the
   delta is the attack surface that was closed, and often reveals what is still
   assumed.
2. **Audit the gated path for a new race/logic flaw.** Reverse
   `PREPARE_FW_UNMAP_BEGIN/CONTINUE` + `RETYPE` end to end. Focus on the ordering
   between the Dekker gate, the TLBI *verification* handshake, and the actual PTE
   write — a TOCTOU between "verify done" and "retype" is the natural successor to
   the old bug. The verification register is a hardware mailbox
   (`gmmu-tlbi-verification-reg/bit` from the device tree); check whether its
   completion can be spoofed or observed stale.
3. **Dispatch/domain confusion.** `REGISTER_DISPATCH_TABLE` is privileged
   (TXM/SK→SPTM). Audit who may register and whether the caller-domain check
   (`< 0x17`) / command-id check (`< 0xf`) can be confused from the kernel domain.
   Handler pointers are PAC-signed, so raw table overwrites are not viable.
4. **Get the device tree** for `v54ap` to resolve `gmmu-tlbi-verification-reg`,
   `issue-gmmu-tlbis-at-retype`, `verify-gmmu-tlbis-at-sync` actual values.
5. Keep the existing PoC as a **regression witness** on pre-fix builds; on 24B119
   it should report no stale translation (confirming the fix), not a bypass.
