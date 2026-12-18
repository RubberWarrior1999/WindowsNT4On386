Expanded NT4 CAS search

halncr.dll 0x3612: AND
ndistapi.sys 0x3a8: XCHG
ndistapi.sys 0x43a: XCHG
ndistapi.sys 0x854: XCHG
ndistapi.sys 0x96c: XCHG
ndistapi.sys 0xb2c: XCHG
ndistapi.sys 0xd29: XCHG

1,344 semantic cases, including 896 simulated concurrent writes. Candidates are not integrated.
HALNCR: EAX/ECX are overwritten before use; arithmetic flags are overwritten before observation.
NDISTAPI: unconditional exchange retry loop; previous EAX and successful CAS flags are preserved.
Integration still requires CPU selection, native >=486 paths, relocations, fault contracts and driver validation.
14 extra kernel calls include ten possible BTS-bit-15 sites and one possible 16-bit-mask OR; ownership
and lifetime protocols remain unproved. Three calls retain essential conditional CAS semantics.
Dynamic resolution and every writer protocol have not been exhaustively proved.
