Video module review

VGA.SYS and VIDEOPRT.SYS have no decoded BSWAP/XADD/CMPXCHG or new Interlocked calls.
VIDEOPRT's CompareMemory/MoveMemory/ZeroMemory exports forward to NTOSKRNL; their
export RVAs refer to forwarder strings, not local memory-copy implementations.

A separate VGA.DLL prototype simplifies its 13 register-BSWAP fallbacks while
retaining the existing CPU dispatch and native >=486 instruction bytes. The
386 body uses PUSHFD/XCHG/ROR/XCHG/POPFD plus its final jump: six instructions
instead of fifteen, with the second PUSHAD/POPAD, CLI and PIC call removed.
All other registers and EFLAGS are preserved. 2704 final-code cases passed
across thirteen CPU profiles and two load bases. No elapsed-time speedup is claimed.

This prototype is not in the v22 ISO and has not had a real graphics-workload boot.
Dispatching once per conversion loop is the next candidate, but indirect entries
must be proved. Hardware port/MMIO access widths, latch operations and order remain
unchanged.
