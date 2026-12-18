# User-mode study on the 80386

The installed-edition census examined 397 System32 DLL files, recognized 368 PE files and classified 861 syntactic XADD, CMPXCHG and CMPXCHG8B matches. Export traversal, relocated-pointer roots, internal instruction bytes and unresolved candidates are distinct classes. Presence in a section does not establish execution.

KERNEL32 concentrates the five named Interlocked exports in the census. Increment and Decrement need the adjusted return value, while ExchangeAdd returns the previous value. NTDLL has internal sites with different liveness conditions. MOV AL,1 does not kill the upper portion of EAX.

Private contextual models covered CSRSRV 2179, 21C6, 21DA and 2211, plus NTDLL CD56 and CD80. Thirteen Z3 queries and 1,536 paired fragment checks retain both proofs and negative controls. LOCK ADD can match the +1 context when EAX is dead at the proper point. The -1 context uses LOCK SUB followed by CMC. INC or DEC alone can preserve the wrong CF, and adding -1 alone can give the wrong AF.

EAX and intermediate flags differ before convergence. Check observers, memory lifetime, access order, exceptions and actual recovery consumers. Retain the historical #UD counts as workload observations rather than general execution frequencies. The approximately 268-cycle synthetic comparison is specific to the private ROM handler.

Keep general CMPXCHG8B separate from specialized kernel operations. Independent per-component locks do not establish a shared atomicity protocol. Preserve the counterexamples concerning publication, reuse, ABA, reentry, partial writes and a descheduled lock owner.
