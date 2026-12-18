# Retained 80386 results

These figures describe the project's preserved Am386 DX/40 laboratory fixtures. Results from other measured CPU families are excluded from this public edition.

| Experiment | Result | Scope |
|---|---|---|
| WIN32K C34F2, C35DB, C369F | About 12 cycles for direct redirection, five for EAX11 and 17 combined | Selected private UP paths, original PrepareWrite and synthetic continuations |
| Astra's three Am386 fixtures | 148 controls, 2,400 measured rows and 72 favorable contrasts | Dispatch, WIN32K and contextual arithmetic. Each has its own functional and clock gates |
| Sol's original-helper matrix | 1,056 variant states | Permissions, absent pages and page boundaries, with stops before external services where required |
| NTOS isolated XADD suffix | Approximately one cycle, below the acceptance gate | 200 rows including eight controls. Both lower confidence endpoints stayed below one cycle |
| MDL mask24 and sub20 | Approximately eight and ten cycles respectively | 312 rows, 24 controls and 288 measurements. Isolated header arithmetic |
| Contextual XADD | Approximately 268 cycles versus a synthetic exception fixture | Does not measure NT4's actual exception handler |
| CAS64 independent exclusion | 56 of 68 histories nonserializable | Abstract concurrency model with separate progress and recovery obligations |

The priority remains the three WIN32K sites. Preserve the second read on mismatch, PrepareWrite, the required flags, CPU selection, interrupt behavior and recovery. Evaluate direct redirection independently if the compact epilogue remains conditional.

MDL arithmetic and byte savings do not authorize changing ownership or page protection. The 128 release candidates without joined identity and the 119 repeated addresses without an observed release remain unresolved. Nested allocation windows must not be counted twice.
