386 / NT4 ATOMIC OPERATION STUDY - NOT INTEGRATED

The active release remains v15. This study changes reports and prototypes
only; installed binaries, disks and VM configuration are unchanged.

CONFIRMED PROTOTYPES
CSRSRV.DLL RVAs 22EE, 2302, 248B, 2568, 2835:
F0 0F C1 01 40 (LOCK XADD [ECX],EAX; INC EAX), with incoming EAX=1,
can use LOCK INC DWORD PTR [ECX]. The produced EAX and CF are dead on
all checked paths; other arithmetic flags match.
KERNEL32!InterlockedExchange entry RVA 5138, CMPXCHG RVA 5143, retry NOP
RVA 5142: MOV EAX,EDX; XCHG [ECX],EAX; CMP EAX,EAX replaces the retry
loop while preserving the old-value return, registers, final flags and RET 8.
All six are prototypes. Integration still requires a 386/486 selector,
final PE/entry/relocation review, paging/COW tests and full Windows boots.
The 486+ path must retain the native implementation.

ISA AND EQUIVALENCE
The 386 supports memory LOCK INC/DEC/ADD/SUB/AND/OR/XOR/NOT/NEG and
LOCK BTS/BTR/BTC. These memory operations and implicitly locked memory
XCHG are usable at CPL3 with ordinary memory access permissions.
INC/DEC preserve CF; ADD/SUB update arithmetic flags. NOT preserves flags;
NEG updates them and sets CF iff the old operand is nonzero. Logical
operations update flags, with AF undefined. BTS/BTR/BTC return the old
bit in CF, preserve ZF and leave OF/SF/AF/PF undefined. XCHG preserves flags.
CLI/STI cannot implement a generic user CAS at ordinary Windows CPL3/IOPL0.
A successful CMPXCHG leaves equal-comparison flags; a replacement RMW must
restore them or prove them dead. Old full-word results, temporaries,
interior entries, address stability and conditional protocols also matter.
Bit index register 47 can address the next DWORD; masking it to 15 in the
first DWORD changes semantics. Bit primitives do not return the old DWORD.

COVERAGE AND LIMITATIONS
417 native source sites and 638 user PE files were screened. The 205
decoded user matches are not all confirmed executable code: executable
sections can contain data tables. Known PE metadata is excluded, but manual
review is still required. Native results were refreshed with the final
analyzer. NOT/NEG symbolic normalization was extended during the first
user scan and was not reapplied to all 638 PEs; KERNEL32 was reanalyzed
separately. This is not a proof that no other logical/unary/bit folds exist.
The 142 native dead-result XADD sites already use LOCK ADD in v15.
INC/DEC/SUB alternatives overlap; these are not additional avoided faults
or a measured performance gain. WIN32K masked counters and native modulo-10
indices cannot be replaced blindly by INC/OR. The separate import-call
scan covers direct IAT and import-thunk calls, not GetProcAddress or every
indirect alias. See import-call-review.json for reviewed loop results.
The scan found 2,284 imported atomic calls, including 13 CompareExchange
calls. Three local loops were reviewed: WS2HELP RVAs 1F77/1FEC increment
only while the count is nonnegative; RPCRT4 RVA 2FAD9 links a node before
publishing it. None is approved for a simple INC/XCHG replacement.

INVISIBLE VALIDATION
All 4,224 cases for the six user prototypes passed at CPL3/IOPL0 in Unicorn,
including modeled preemption for InterlockedExchange. No full Windows
paging or multiprocessor execution is claimed. Another 6,336 cases for
12 primitives passed value and defined-flag checks. LOCK NEG writes the
correct value in all 528 Unicorn 2.1.4 cases but has 524 flag mismatches;
the failing result is preserved. Independent invisible QEMU TCG -cpu 486
execution at CPL3/IOPL0 confirmed NEG(1)=FFFFFFFF, EFLAGS=97, with and
without LOCK. This test did not use the Windows VM. CLI/STI #GP checks
and three register-bit-index 47 counterexamples also passed.

REPRODUCIBILITY
Attached scripts require the existing nt4-386-audit project, source images
and installed pefile, Capstone, Keystone and Unicorn libraries. This ZIP
contains no Windows binaries or disks and is not an installable patch.
All reported addresses are RVAs, not file offsets or loaded addresses.

IMPORT SCAN COUNTS
{
  "user_pe_files_screened": 638,
  "call_sites": 2284,
  "apis": {
    "InterlockedIncrement": 930,
    "InterlockedDecrement": 1065,
    "InterlockedExchange": 268,
    "InterlockedCompareExchange": 13,
    "InterlockedExchangeAdd": 8
  },
  "compare_exchange_calls": 13,
  "compare_exchange_backward_loop_candidates": 3
}

FUENTES / SOURCES (Intel primary documentation)
https://read.seas.harvard.edu/~kohler/class/aosref/i386.pdf
https://cdrdv2-public.intel.com/774492/325383-sdm-vol-2abcd.pdf
https://intel.github.io/SDM/instruction/CLI.html
https://cdrdv2-public.intel.com/929356/334569-093-sdm-vol-2d.pdf
