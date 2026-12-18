# Progressive Performance superoptimizer v32

v31 remains unchanged as the independent reference. This revision adds known-bit/relational extension elimination, shift/mask composition, complete ADC/SBB state, constant factor/signed-digit chains, real RVA counters, contiguous-space certificates and a 0/1 integer selector. No OS binary or ISO is modified.

Priority research: 13 modules, 284 budgeted windows, 40 windows with 420 proposals. Overlapping windows/UP/MP alternatives are not unique integrated instruction counts. Profile-directed resynthesis adds 36 proposals in two hot constant windows.

Independent checks: 3840 ADC/SBB states, six 16/32/64-bit result/carry proofs, 208 known-bit invariants, 6976 base and 576 incremental full-state contexts. Replayed counterexamples remain permanent regressions. All approvals require UNSAT; unknown/timeouts do not pass. Undefined incoming CF is rejected rather than treated as a known carry.

## Dynamic profiles

A privately relinked 86Box executable instruments interpreter dispatches, without modifying shared emulator inputs. Calibration observed exactly [1000,1000,0], including a never-executed interior byte. One invisible NT4 Am386 boot completed GDI and all 390 Unicode cases with the expected output-history hash. 689 watched addresses yielded 198 nonzero counters, with 231 kernel addresses bound to captured bytes. The global published prefix is an interpreter dispatch ordinal, not physical hardware retirement accounting. Only the complete published prefix is claimed; the unflushed suffix is omitted.

This is boot plus diagnostic GDI/Unicode workers, not representative desktop time. Wildcard-CR3 user aggregates, nonresident/mismatching bytes and known initialization-patch overlaps are not admitted as globally bound profiles. Other CPU frequencies and MP execution are not invented.

NTOSKRNL windows 0x9F31 and 0xA01F multiply by 40 and executed 17,837/6,645 times in this observed prefix. Their fastest measured Am386 variants saved about 17 emulator cycles at the documented fixed input seed, while growing at least one byte. Multiply timing may depend on operands, so this does not certify the runtime operand domain or a whole-OS improvement. The selector explicitly holds `input_domain_verified=False`.

## Timing, space and integer selection

680 new whole-sequence PIT samples cover the five CPUs, at identical executable addresses with equal common harness overhead. `bench/`, `hot-bench/` and `pareto.json` preserve measured CPU-specific alternatives, including faster/larger versus smaller originals. Unmeasured candidates are not classified as slower. Hardware, emulator and Windows timings remain separate.

The space certifier handles a pure complete block with an existing relocated JMP terminator, preserved destination and a contiguous unreachable tail, RX/same-page contract, no interior entries/relocations and proved reference closure. Controlled positive ROM cases never count as OS capacity. The real pass certifies zero bytes; overlapping potential savings and unclassified reservations are not pooled.

The integer model maximizes measured saving × verified frequency; equal-profit ties prefer XADD/CMPXCHG, then BSWAP. Binary constraints enforce source/CPU identities, mutual exclusion, overlapping windows/zones, producer-dependent capacity, legal same-function placements and growth budgets. Growth competes with helpers for certified contiguous space; fragmented holes cannot be fictitiously combined. Every chosen combination still needs joint timing, since individual decode costs need not add exactly.

The model passed a small independent exhaustive oracle and negative/growth/fragmentation gates. Applied to 446 real alternatives and 153 helper requests per CPU, it correctly selects nothing: reference/layout/fetch certificates, real free space and workload input-domain timing remain incomplete. Helper inline size/exception proofs are not invented. See integer-problems.json and integer-selection.json.

## Separate future backends and preservation

Memory and atomic interfaces are independent and release-disabled. Bounded research models retain counterexamples for removed faulting reads, RO/COW, failed-CAS write intent, cross-page/segment checks, volatile/independent reads, non-linearizable split compare/write and revalidation after fault resolution. They are not complete x86/NT MMU, exception or SMP proofs. The pure backend cannot silently enable them.

No trampoline was removed, helper reintegrated or binary byte recovered by v32. Original Performance/native CPU routes, retained ISO and recovery capsules remain unchanged. Future integration needs indirect-reference closure, certified placement, operand profiles, more workloads/CPU profiles, full exception/concurrency tests and installation/stability. Exact bytes, source offsets, proofs, profiles, CPU timings and rejection reasons are in catalog.json/CSV and the longer Spanish report.
