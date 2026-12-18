WINDOWS NT4 FOR 386 - v20 - INTEGRATED CONDITIONAL CAS HELPER - 2026-12-02

v20 is active; the exact v19 disk/config are retained for rollback. Only
NTOSKRNL.EXE and KERNEL32.DLL change; 63 other payload binaries are identical.
All 66 payload paths were verified. Production WINLOGON is original; no ISO.

KERNEL32 InterlockedCompareExchange uses its cached ID/AC/CPUID selector.
486+ runs original CMPXCHG; the 386 calls a private kernel service. The full
expected-value condition, old-value return, nonvolatile registers, stack
and arithmetic flags are preserved. User mode never executes CLI/STI.
The helper checks all pages for read access before write preparation, uses
native MmAccessFault with IF enabled for paging/COW, then revalidates every
page under CLI before the conditional commit. Already-RW pages stay fast.
Failed comparisons still prepare/write the old word, including COW effects.
SSDT/IDT remain unchanged; ordinary QSI classes replay their original entry.

CF distinguishes an old word from an error; private EDI carries the fault
address and private ZF the access type. The wrapper builds native exception
and full general/segment context records, preserving original CMPXCHG PC,
argument/return stack, comparand, pointer, exchange value and nonvolatile
state. NtRaiseException performs native first-chance dispatch. AV, guard and
stack-overflow statuses are direct; other paging failures become IN_PAGE_ERROR
with the underlying status, matching this build's page-fault path.
A scoped post-validation/context-conversion hook restores hardware-fault RF
only for the marked private CAS context on an admitted 386 with exact PC/CS.
Ordinary exceptions and 486 follow the displaced original instructions.
Ten actual guest error cases match original 486 code, parameters and captured
GPRs/selectors/flags exactly: null/low/probe/kernel/overflow addresses,
readonly matching/nonmatching CAS, noaccess page crossing, guard notification
and user-handler protection repair followed by continuation. Resuming at the
original CMPXCHG PC on a 386 can use the retained user #UD fallback in that
exceptional case; normal helper calls do not generate #UD. The old #UD hook
is byte-identical to v19.

Actual pagefile sections and fresh untouched PAGE_WRITECOPY aliases verify:
successful CAS changes only the private view; failed CAS also privatizes
(later source write 7->13 leaves its alias at 7); cross-page CAS changes
12345678->89ABCDEF without changing the source. Fresh demand-zero page
crossing also passes. Test views and section handles are released.
A real second thread publishes 22222222 after the caller observed 11111111.
Conditional CAS-to-zero returns 22222222 and preserves it on both CPUs.
WS2HELP 2280 retains that condition and its unchanged CALL uses the new central
helper on 386. No unconditional XCHG replaces that conditional clear.

Separate searches: 638 user PEs / 13 CAS imports yield one known zero-write
site, WS2HELP 2280; mismatch exits to 22da rather than retrying arbitrary values.
No new fixed-constant XCHG site is approved. Earlier 99 XCHG loops accept any
exchange argument. A fresh bit/NOT scan checks 658 PEs, 23 opcode-prefiltered
modules and 209 decoded CMPXCHG sites; no new BTS/BTR/BTC/NOT site is approved.
Some decoded bytes are code-generator tables rather than proven executable
flow. WIN32K uses full-DWORD conditions/old values. FLTMGR.SYS is absent;
Server 2003 RVAs are not NT4 sites. Static review limitations remain explicit.

Scope: exact UP build, one 386, 32 MiB ordinary RAM, no NMI/DMA writers or SMP
atomicity claim. No physical-hardware timings or damaged-device I/O faults;
I/O status mapping is unit-tested. The previous prototype's 11% timing is not
reclaimed for the changed final error implementation. Idle boots verify
resident bytes/caches, not every historical call site. Historical payloads
retain prior evidence. Full catalog: 830 earlier rows plus three new detours.

Build/test/audit/guest/verify/promote scripts require the existing project,
exact v19 inputs, Python libraries and emulators. Test WINLOGON is laboratory
only. Production disk uses original WINLOGON. Roll back with saved
86box-v19.cfg and disk while the emulator is stopped. ZIP includes full
payloads, bilingual notes, catalog, scripts and evidence, without ISO/VM disks.

EXACT BUILD / SITIOS EXACTOS
Private class: 0x386ca500, NtQuerySystemInformation / INT 2E, existing service 0x7c.
Kernel QSI detour: RVA 0x588bc, native continuation 0x588c2.
Kernel helper: RVA 0xf9d40, 446 bytes.
Kernel selector: RVA 0xf9f60, 143 bytes.
Kernel exception hook: RVA 0x1c680, continuation 0x1c686.
RF helper: RVA 0xfa020, 90 bytes.
KERNEL32 export: RVA 0x514c. Original CMPXCHG remains RVA 0x5159.
KERNEL32 wrapper: RVA 0x5c110, 363 bytes.
Native gateway: RVA 0x5c100.
CPU cache: RVA 0x5c000; 0=uninitialized, 1=386, 2=native.
NtRaiseException syscall ID 0x84; CONTEXT_FULL plus private marker 0x40000000.
Full emitted assembly, exact source/output hashes and relocation RVAs: cas.json.

VALIDATION COUNTS / CASOS
Helper: 864; CPU gate: 208; CPL3 wrapper:
2496; error contexts: 20; scoped
RF fix: 14. CPU profiles: 13; kernel/user bases: two.
Fixed-constant loop equivalence prototypes: 245 CPL3 cases, constants 0,1,-1,
0x80000000,0x12345678. These are not additional installed call sites.
Original export context reference: v20-reference486-final-seh.
386/486 SEH+COW+thread workloads: v20-386-thread-final / v20-native486-seh-thread.
Final normal-WINLOGON boots: v20-private386-final (210s; 90s after logon),
v20-native486-final2 (150s), both invisible, no bugcheck.

ACTIVE / ACTIVA
vm/original-386/86box.cfg -> disk-386-v20.img
SHA256: 18c072b7ab60a82d475610c73b256f3246d9688f11509bc5803431fa2453653a
Rollback: 86box-v19.cfg -> disk-386-v19.img
SHA256: e40c3155e128259097a2d8e27e683364120760f0a5a887d6efcfc108cf464744
NTOSKRNL SHA256: ff1180c1659bdaf5c911521a609997fbb94f05893bafee762b361b7338948a63
KERNEL32 SHA256: e4ca21e079ebf26cf579f846f505b04d11e8aae0d855552d8ead29c30576ba8f

PRIMARY GUIDANCE / REFERENCIAS
https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-exception_record
https://learn.microsoft.com/en-us/windows/win32/debug/exception-dispatching
NT4 binary layouts/IDs/offsets were verified locally, not inferred from current docs.
