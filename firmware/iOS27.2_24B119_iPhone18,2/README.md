# iPhone18,2 (iPhone 17 Pro Max) — iOS 27.2 (24B119) SPTM / TXM extracts

Firmware extracts for extending the Terminus flow to SPTM devices. The current
fork targets iPhone12,3 (A13), where page-table protection is PPL. iPhone18,2
(A19 Pro, T8150, board `v54ap`, codename RaveB) instead uses SPTM for page-table
ownership and TXM for code-signing/trust policy, so the momentarius GPU-TTBR
technique does not apply as-is. These are the binaries to reverse for that port.

## Source

- IPSW: `iPhone18,2_27.2_24B119_Restore.ipsw` (13,155,833,430 bytes)
- SHA1: `afd3b000b08f0bce28e8eb8fac55b78dcffc1b38` — computed on the local copy
  and matched against ipsw.me (identical)
- Apple CDN: <https://updates.cdn-apple.com/2026FallFCS/82995481-b196-4d33-bd11-97788acc1d53/iPhone18,2_27.2_24B119_Restore.ipsw>
- Released 2026-10-26; reported unsigned by ipsw.me at extraction time (2026-12-30)

## Files

| File | What it is |
| --- | --- |
| `sptm.t8150.release.im4p` | Raw IM4P from `Firmware/sptm.t8150.release.im4p` in the IPSW (type `sptm`, LZFSE, no KBAG) |
| `sptm.t8150.release.macho` | Decompressed SPTM payload, 1,327,136 bytes |
| `txm.iphoneos.release.im4p` | Raw IM4P from `Firmware/txm.iphoneos.release.im4p` (type `trxm`, LZFSE, no KBAG) |
| `txm.iphoneos.release.macho` | Decompressed TXM payload, 557,088 bytes |
| `BuildManifest.plist`, `Restore.plist` | Manifests from the IPSW root |
| `firmware-keys-theapplewiki.json` | Published keys for this build (AEA rootfs/systemos/exclaveos/recoveryos, SEP keybags) |

Neither SPTM nor TXM is encrypted: the IM4Ps carry no keybag and the payload is
only LZFSE-compressed (`bvx2` magic). No firmware key is needed to read them.
The Apple Wiki keys page for this build lists no SPTM/TXM/iBoot/LLB keys:
<https://theapplewiki.com/wiki/Keys:RaveB_24B119_(iPhone18,2)>

## Binary facts (ipsw v3.1.764)

SPTM (`sptm.t8150.release.macho`):
- arm64e `MH_EXECUTE`, PIE; load base `0xfffffff027004000`, entry `0xfffffff0270bc388`
- `__TEXT_EXEC.__text` 0x625f0 bytes; `__LATE_CONST` 0x90000; `__BOOTDATA` 0x18000
- UUID `6FB95ED6-BE8A-39CF-862B-250BA7EFD5A5`, source version 820.40.24.0.0

TXM (`txm.iphoneos.release.macho`):
- arm64e `MH_EXECUTE`, PIE; load base `0xfffffff017004000`, entry `0xfffffff017084000`
  (in `__TEXT_BOOT_EXEC`)
- Has a `__TEXT.__info_plist` section
- UUID `1EB0EB97-F667-3470-97B9-1CD95D26246F`, source version 217.0.2.0.0

## How to extract

An IPSW is a ZIP. SPTM/TXM live at `Firmware/sptm.<chip>.release.im4p` and
`Firmware/txm.iphoneos.release.im4p`. With [ipsw](https://github.com/blacktop/ipsw):

```sh
# pull SPTM + TXM out of the IPSW
ipsw extract --sptm -o out iPhone18,2_27.2_24B119_Restore.ipsw

# strip the IM4P container and LZFSE-decompress (default; --raw keeps it compressed)
ipsw img4 im4p extract -o sptm.macho out/sptm.t8150.release.im4p
ipsw img4 im4p extract -o txm.macho out/txm.iphoneos.release.im4p

# inspect
ipsw img4 im4p info out/sptm.t8150.release.im4p
ipsw macho info sptm.macho
```

Without ipsw: unzip the two entries, walk the IM4P DER header to the OCTET
STRING payload, and LZFSE-decompress it. For encrypted components (SEP etc.)
add `--iv`/`--key`, or `--lookup --lookup-device iPhone18,2 --lookup-build 24B119`
to auto-fetch published keys from theapplewiki.com.
