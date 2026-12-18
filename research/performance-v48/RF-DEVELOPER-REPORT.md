# RF completion and fault-frame reproduction — 86Box 6.0

Prepared locally; not submitted. No Windows guest is required.

Official release: [v6.0](https://github.com/86Box/86Box/releases/tag/v6.0), Windows x64 b9001, pinned tag commit 4fef696a4eead1d55a28d6ac0e5bd2864e5454da. Archive and executable hashes are in official-provenance.json. The release binary lacks the model symbols used by our private clock observer: requested CPU settings and reset EDX signatures are evidence of configuration, not a certified effective clock. Both requested 486 engine modes ran; this ROM does not attest entry into compiled blocks.

The fixture constructs an IDT, loads RF through IRETD, executes each tested body and records the flags image delivered to INT3. In the official build RF remains set after NOP, MOV, ADD, LEA, XCHG, PUSH/POP, operand-prefixed NOP and segment-prefixed MOV in all three configurations. These are successful completions. REP NOP is exploratory and excluded from the normative claim.

The [original 80386 manual §12.3](https://www.scs.stanford.edu/05au-cs240c/lab/i386/s12_03.htm) describes RF clearing on successful ordinary instructions and RF set in saved fault frames. The official fixture separately records RF=0 in #UD, #DE and #PF frames. Its #PF handler maps the missing page and retries the same MOV exactly once, producing 0x13579bdf. INT3 is a trap; its saved image must not be treated as an automatic fault-RF test.

IRETD loads RF=1 and RF=0 correctly in the recorded cases. For POPF, the [instruction page](https://www.scs.stanford.edu/05au-cs240c/lab/i386/POPF.htm) says RF is unaffected, whereas the chapter's broad description is less precise. We report the raw results separately: official POPFD/POPF16 preserve RF; local 486 clears it. This package does not use the POPF difference alone to establish a cross-generation defect.

The local reference differs from the release: local 386 retains RF after ordinary completion but saves RF=1 on faults; local 486 clears it after ordinary completion and saves RF=1 on faults. No diagnostic change was used for NT4 timing or stability.

Reproduction: RF-extended.asm and RF-extended-payload.bin contain the custom payload, loaded at linear 0x10000 by the custom machine firmware. The machine ROMs and configurations are included. Obtain the official executable from the recorded release and supply the VGA ROM required by the configuration using your normal 86Box ROM set (not included). Run each configuration to HLT at marker 0x4800f00d; read 17 records of 16 little-endian DWORDs at 0x81000, stride64. Record offsets: 0=INT3 EFLAGS; 1=INT3 EIP; 2=count; 3=fault EFLAGS; 4=fault EIP; 5=fault count; 6=PF EFLAGS; 7=PF EIP; 8=PF count; 9=CR2; 11=EAX; 12=fault vector. The host harness is included for reproduction within this project and its existing dependencies.

Out of scope: task switches, nested debug exceptions, real hardware, full debugger behavior and a general correction. The v47 NOP-only diagnostic is not a fix for these additional cases. The original v47 package remains unchanged.
