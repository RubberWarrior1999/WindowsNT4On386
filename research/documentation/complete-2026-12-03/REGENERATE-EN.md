# Exact ISO regeneration and regression rollback

Use `documentation/recovery/restore_media.py`, Python 3.11+, and the complete recovery directory. It needs no original ISO, emulator, makecab, network or Drive. A compressed independent v12 base and forward deltas reconstruct v12/v21/v22/v25 exactly; the compressed v19 disk seed is also available. All five round trips matched their original SHA-256 before cleanup. Existing output files are refused, intermediate/final hashes are mandatory.

| ISO | Bytes | SHA-256 |
|---|---|---|
| v12 | 534665216 | `3cf48d8c30f11c9c5d319a68c83e36dd8b0ace20439df6ef4a7160183d38529d` |
| v21 | 547246080 | `207951db1a1813017059503fa9f4628052f50722129673a35efaca4fbb754e91` |
| v22 | 548872192 | `1d68464ff9df13af8ab852f99505f889fb3f2aa31f9289c27e706d0b4ed896bb` |
| v25 | 554196992 | `09288cce5a0bb1740696f112a55bfe95eb7682df040ebeb06170c07365ec0606` |

From the project root:

```powershell
python .\documentation\recovery\restore_media.py list
python .\documentation\recovery\restore_media.py v22 --output "..\Windows NT 4.0 - 386 v22 guarded BTS experimental.iso"
python .\documentation\recovery\restore_media.py v25 --output "..\NT4-restored-v25.iso"
Get-FileHash -LiteralPath "..\NT4-restored-v25.iso" -Algorithm SHA256
python .\documentation\recovery\restore_media.py disk-v19-seed --output .\vm\original-386\disk-386-v19.img
```

Run only the restoration you need, using a fresh output path. Change the key/name for v12/v21. v25 restoration works even if the retained ISO is missing/corrupt. The v19 seed hash is `e40c3155e128259097a2d8e27e683364120760f0a5a887d6efcfc108cf464744`; it restores the exact fixture required by old clone preparers without overwriting the definitive v20 disk.

Keep base-v12.zlib, every .nt4delta, disk-v19-seed.zlib, manifest.json and restore_media.py together. Preserve an external copy for host-storage-loss protection. The package is 371,349,182 bytes and does not depend on the retained ISO. Test rollback in a clone with identical CPU/FPU/RAM/ROM/disk options; never install over the definitive VM merely to compare revisions.

## Rebuilding modified code rather than restoring exact media

Versioned payloads, assembly and manifests remain, and the master documentation freezes generating scripts in sources/. Use a separate work copy and new output names; builders deliberately refuse overwriting existing builds. make_fast_cas_iso.py builds v21 from v12 with v20/fast-CAS payloads; reports/iso-v22/build.json identifies the next integration; build_optimization_v24.py/build_boolean_v25.py/make_boolean_iso_v25.py build the strict cohort from v22 and preserved admission/test reports. boolean-v25/iso/build.json records all ISO/Joliet member hashes/extents and LAYOUT updates. build_maxperf_v30.py --revision2 emits experimental payloads only; there is no promoted maxperf ISO and v31 integrates no new candidates.

Recompressing with makecab may change archive metadata/SHA while leaving expanded binaries equal. Source rebuilding therefore is not a promise of bit-identical media. Use the verified restoration package for exact identity.

Validate ISO/Joliet, El Torito, extraction, PE checksums, UP/MP distinction, LAYOUT sizes, source bytes, flags/registers, references/relocations, faults/COW/concurrency and native CPU routes. Then validate fresh installation/boot/desktop/apps/long stability in copies. Manual cycles, PIT model costs and Windows performance are distinct evidence categories.

Earlier already-deleted initial ISOs are not claimed exactly recoverable; v12 is the oldest complete recovery point. Other obsolete test disks are not all archived. cleanup-plan.json and cleanup-result.json preserve exact removal paths/hashes; historical references to removed files remain evidence, not current availability.
