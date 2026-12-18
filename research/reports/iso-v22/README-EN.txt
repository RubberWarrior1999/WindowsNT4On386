NT4-386 v22: XCHG, LOCK AND and guarded WIN32K BTS integration
Date: 2026-12-02

ISO: C:\Users\user\Downloads\Windows NT 4.0 - 386 v22 guarded BTS experimental.iso
Size: 548872192 bytes
SHA-256: 1d68464ff9df13af8ab852f99505f889fb3f2aa31f9289c27e706d0b4ed896bb
The v21 ISO and definitive v20 VM remain unchanged.

INTEGRATED CHANGES
NDISTAPI: six full CMPXCHG/JNE exchange loops use XCHG on the 386, preserving old
EAX and successful-CAS flags. RVAs: 0x3A8, 0x43A, 0x854, 0x96C, 0xB2C, 0xD29.
HALNCR: loop 0x360E..0x361B (CAS at 0x3612) uses LOCK AND. Old EAX and computed
ECX are reconstructed. Three other XADD/CMPXCHG sites receive generic direct
fallbacks. Native >=486 loops, LOCK prefixes and relocations are preserved.
WIN32K UP/MP: eleven call sites use a shared guarded bit-15 helper. The 0x1B524
conditional thread-owner acquisition and both WS2IFSL conditional calls remain
unchanged. The eleven RVAs are 0x5db5, 0xb466, 0xb5a5, 0xb69e, 0xc76a, 0x12bcd, 0x15119, 0x1fcd5, 0x2ee7d, 0x9008e, 0x99988.
The apparent variable OR at 0x5DB5 is also bit 15: ESI is set to 0x8000 at 0x5D7A.

FULL-WORD CONDITION RETAINED
The existing CPU policy admits one real 386. Desired must equal expected OR
0x8000, and the DWORD must be aligned. After normal memory preparation, the
helper compares the complete DWORD again under CLI and executes LOCK BTS only
on a match. A mismatch returns the current value and writes that same value
back, preserving a concurrent replacement and the failed-CAS write attempt.
GPRs, arithmetic EFLAGS, IF, fastcall stack cleanup and the original kernel CAS
fault PC (bound export +4) are preserved. Unexpected operand shapes/alignment
tail-call the existing direct 386-compatible callee. CPUs >=486 always use the
original native callee. Imports and VGA helper bindings remain unchanged.
An unconditional BTS is unsafe: expected 7/current 0x10007 must fail without
changing memory, whereas blind BTS would produce 0x18007.

VALIDATION
2,714 final-code cases: 1,224 driver cases, 96 full AND-loop cases, 86 driver
paging cases, 1,280 WIN32K call cases and 28 paging/error/concurrency cases.
WIN32K uses actual UP and MP kernel helper code across 13 CPU profiles and two
load bases, including IF=0/1 and register/flag checks. Another 88 cases verify
the diagnostic probes, which are never included in the ISO.
Normal 386/486 clones booted with original WINLOGON and exact production calls
and helper bytes, with no bugcheck. Diagnostic clones ran two real GDI threads,
64 rounds each: create/select/draw/check/restore/delete DCs, bitmaps, brushes,
pens and fonts. All eleven sites executed on both CPUs: 4660
calls/4660 BTS executions on the 386, and 4635
calls/zero BTS executions on the 486. Worker pixel/type checks passed; no BSOD.
Every guest test was invisible. These counts are not performance measurements.

ISO AND LIMITS
Four PE paths and LAYOUT.INF change. ISO9660/Joliet, PE checksums, El Torito and
20,406 unrelated file aliases were verified. HALNCR's x86-only size entry was
also corrected. Final PE files are byte-identical to the tested files; the
metadata finalization changes only five size characters in LAYOUT.INF, with
the prior preparation SHA recorded in build.json.
No complete fresh installation was repeated. Optional NCR/TAPI paths have
machine-code, paging and concurrency tests, not real NCR hardware or live TAPI
traffic validation. 386 support remains one CPU and ordinary RAM below 32 MiB,
excluding NMI/DMA writers. No speedup is claimed for the guarded BTS helper.

SEPARATE VIDEO REVIEW
VGA.SYS/VIDEOPRT.SYS have no BSWAP/XADD/CMPXCHG opcode bytes in executable
sections. VIDEOPRT memory helpers forward to NTOSKRNL. Device access widths and
ordering are unchanged. A separate VGA.DLL prototype simplifies thirteen 386
BSWAP bodies from fifteen to six instructions while retaining the CPU selector,
all other registers/EFLAGS and native >=486 bytes. It passed 2,704 cases, thirteen
CPU profiles and two load bases. It is NOT in this ISO and still lacks a real
graphics-workload boot and elapsed-time measurement.

EVIDENCE
sites.csv; validation.json; cas-folds-v22/*.json; cas_folds_v22.py;
make_atomic_v22_iso.py; guest_gdi_v22.py (diagnostic-only).
