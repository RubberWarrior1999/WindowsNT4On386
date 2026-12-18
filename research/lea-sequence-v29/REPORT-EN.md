# LEA sequences v29 — historical evidence

Final-state and instruction-boundary proofs are separate. The generator infers affine bit-vector expressions and enumerates SIB/factored LEA chains with retained flag-producing suffixes. No auxiliary register is assumed dead.

Validation: 608 independent 16/32-bit IMUL overflow contexts, seven functional/boundary regressions, 36 protected-mode TF/fetch-fault/breakpoint cases, and 384 whole-sequence PIT samples. Execution breakpoints were observed only in the Am386 profile; repeated RF rearming was not certified by this historical harness.

The original census covered 1,889 binaries with three LE/LX page-size errors; 160 queued windows produced 34 alternatives at 18 windows. Keep those coverage limits explicit. The new v31 census covers all 1,892 binaries without errors, at lengths 3–16 and without a LEA prerequisite; it does not retroactively replace the v29 two-instruction census.

Measured example fusions saved emulator cycles, while an equal-boundary SIB encoding did not. Exact values are in bench/results.json/CSV. No physical-hardware or global-OS improvement is claimed. No fusion was integrated under the old strict policy. The new experimental policy accepts internal TF differences but preserves every functional, memory, reference and per-CPU timing gate.
