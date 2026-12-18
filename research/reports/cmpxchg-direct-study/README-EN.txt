DIRECT CMPXCHG STUDY — NT4 v14 — 2026-12-02

The 113 native CMPXCHG sites comprise 6 LOCK-prefixed and 107 unprefixed sites,
including both alternative UP/MP kernels. No installed PE or VM was modified.
v14 already implements a direct CMP/JNE/MOV core protected with CLI on the 386.

AFD.SYS, CAS RVA 0x2E9, function 0x2C0: increment only if nonzero. A guarded
PUSHFD/CLI + test + LOCK INC + POPFD prototype preserves zero, the old-value
SETG AL result, final flags, live registers and stack return. 528 cases passed.
The candidate is 46 bytes versus the original 62, excluding CPU selection,
paging preparation and detours. It is not an installable patch.

WIN32K 0xC3470/0xC3494: increment/decrement fast paths must respect control bit
0x8000 and the original slow path. Twelve cases demonstrate why blindly replacing
the CAS with LOCK INC/DEC changes behavior when that bit is set.

NTOSKRNL 0x352CD / NTKRNLMP 0x37EC5: UP/MP circular-index variants compute the
remainder of (32-bit value+1)/10. LOCK INC/ADD alone would map 9 to 10, not 0.

99 loops are unconditional exchanges: CMPXCHG [ECX],EDX retries itself without
recomputing arithmetic. MOV EAX,EDX; XCHG [ECX],EAX; CMP EAX,EAX preserves the
terminal register, memory and flag state in 3168 checks. Memory XCHG has implicit
locking and exists on the 386. Paging/COW preparation must still be retained.
Eight remaining sites are general conditional CAS; one is an MP spinlock wait.

A single unprefixed CMPXCHG is still indivisible with respect to ordinary IRQs
on its own CPU. Splitting it adds interrupt boundaries. The executed interleaving
model loses an ISR update without CLI and preserves it with CLI. Both generic
cores passed 3616 state checks each in the absence of interference; that does
not establish interrupt safety for the unprotected core. WIN32K's lock-prefix
table also permits the UP loader to NOP some LOCK prefixes.

Domain: one CPU, resident writable ordinary RAM, no NMI/DMA writers. CLI is not
an SMP/NMI substitute for LOCK. Integration must preserve CPU selection/native
486+ behavior, COW/permissions/both-page preparation, flags and old-value outputs.
Supervisor writes can bypass RO protection on a 386; a short core does not justify
dropping memory preparation. No timing or new VM boot was performed. Integration
requires paging and boot validation. No unconditional one-instruction arithmetic
replacement was approved; the guarded AFD and exchange loops are the priorities.

Files: sites.csv/sites.json, results.json, prototype-cores.asm and
afd-guarded-increment.asm. Full reproduction: python audit_cmpxchg_direct.py.
--cached verifies identical source hashes and core bytes before reusing 10400
semantic cases, then reruns the AFD, WIN32K and interrupt-interleaving tests.
The Spanish report contains complete locations and primary-source links.
