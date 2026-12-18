NT4 386 — v15 — AFD AND XCHG EXCHANGE LOOPS — 2026-12-02

The active vm/original-386/86box.cfg selects disk-386-v15.img. The exact v14 disk
and 86box-v14.cfg remain for rollback. No new ISO was generated. See the v14 and
historical documentation for the installer, CPU detector, memory and user #UD.

Four binaries change: NTOSKRNL, AFD, SERRDR and STREAMS. The MP kernel, NTFS, TDI,
WIN32K and VGA are byte-identical to v14. Coverage remains 457 native sites,
142 direct LOCK ADD, 16 kernel BSWAP and 20 unchanged QUARTZ user BSWAP sites.
Totals include alternative UP/MP kernels, never loaded together.

99 exchange loops: 76 NTOSKRNL, 7 SERRDR, 16 STREAMS. The 386 path retains operand
resolution and I386StaticPrepareWrite. It loads desired data from saved EDX,
executes XCHG [EDI],EAX, stores the previous value into saved EAX, and produces
the successful-comparison flags with CMP EAX,EAX. The relocated JNE terminates.
486+ retains the original CMPXCHG instruction and its retrying JNE, with no
386 memory preparation. This optimizes whole loops, not arbitrary isolated CAS.

AFD original function 2C0..2FD, CAS 2E9: an entry detour selects CPU mode.
486+ replays the exact six-byte prologue, then executes the untouched body from
2C6, including LOCK CMPXCHG at 2E9. External targets/code pointers were checked.
The 386 reads [object+4] with the caller's original IF. Initial zero returns
without write preparation. Nonzero reproduces pre-CAS registers, saves context,
disables IRQs and calls the original preflight with source EIP 2E9. It rereads
the count after preflight under CLI, because paging/COW may have allowed an
intervening writer. Newly zero is not incremented; otherwise LOCK INC commits.
Saved registers reproduce the final equivalent CAS attempt. POPAD/POPFD restores
the original IF; TEST old-count and SETG AL preserve return value and flags.

The standalone 46-byte prototype excluded integration overhead. The installed
AFD image grows 32 bytes over v14 after retaining selection, contexts and paging.
The three other changed PE sizes remain unchanged due to payload alignment.
No measured cycle-speedup claim is made.

CPU/paging helpers, exported RVAs, original imports/exports and user-only #UD
gate remain identical to v14. Permissions, COW, page-crossing operands, RAM/user
bounds and original IF checks remain. Scope remains one CPU and 32 MiB ordinary
RAM; CLI is not an SMP/NMI/DMA replacement for hardware locking.

23168 new checks against final PE images: 5712 general static cases; 12672 full
exchange loops; 2112 full AFD function cases; 104 AFD paging/mutation/failure
cases; 1188 XCHG COW/page-crossing cases; 192 memory-helper and 1188 user/COW/#UD
regressions. Both CPU routes and two load bases are exercised. PE audit checks
checksums, relocation uniqueness, import/export preservation and native opcodes.

Final boots were invisible: Am386DX40/387/32 MiB in 86Box 5.2 on a private desktop
that was never activated; 486/32 MiB in QEMU TCG with display=none and disposable
snapshots. Both reached CSRSS, Winlogon, services and LSASS without BSOD. The 386
was observed for at least another 90 seconds. RAM verifies 76 resident kernel
XCHG sites, detours and GDI helper bindings. No GUI input, host screenshots,
password entry or interactive logon was automated.

Capture module lists disclose which drivers loaded. Absent drivers, including
AFD when no network workload loads it, have PE/semantic/paging-model tests;
the boot is not a real workload of those drivers. Unicorn runs the real preflight
but models native MmAccessFault. A tool-service restart interrupted first boots;
the complete final2 runs are the evidence used for promotion.

instruction-sites.csv/json contain all 477 sites and exact RVAs/offsets/bytes.
AFD entry 2C0 is distinguished from preserved native opcode 2E9. Per-binary
*.static.json and afd.sys.guarded-increment.asm record complete integrated code.
Build: python kernel_386_v15.py. Tests: test_static_v15.py,
test_xchg_paging_v15.py, test_regressions_v15.py and audit_pe_v15.py. VM preparation
uses isolated copies; promotion preserves v14. Dependencies: pefile 2024.8.26,
Capstone 5.0.7, Keystone 0.9.2, Unicorn 2.1.4. The ZIP excludes HDDs, ISOs,
emulators and RAM dumps. See the Spanish notes for complete details.

OUTPUT SHA-256
47db76fa52e3c11d766e9604d03a50622d6efa8dfe8bc0e50a2b810efa057336  afd.sys
dd02a8dfe81fdfb56654d577f7c0798117fa95a54849e6bf405ef5b5f1d51ad6  ntfs.sys
99373caf5d437625b9853fa5a413d7335c87092eaeac538fbf7a5f5d7e4eb1b3  ntkrnlmp.exe
93689fbae717e6060758759dd6b6368313272b4b7ffb992a368f2565ae06b63d  ntoskrnl.exe
5ca4e17bf30d5b207e90ef52cde28b6bcfd0946273a71ff246668a5bd43177cc  serrdr.sys
482f9446fb3c3c83d19f2cd1daa4c75e733d835da52480a3a0b01aa681f7c465  streams.sys
f39ea53cea1ce4a4ffe53d8e78c365665ab99351cdd4efcf9e255fd8b6fe04e3  tdi.sys
3fd5665dccd53235dfad47713016210d5d665b732e4edcfbf9a3b2bec652086a  vga.dll
d647fd13e81fdb46cc37e46ec647edd448afefe169a4b03494477e8d0f0917d0  win32k.sys
6e648e8f754fb6da1d9f05eb8484271e7a8dc0853487a8749a29c8f864dea060  quartz.dll
