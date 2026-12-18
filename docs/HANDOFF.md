# 80386 engineering handoff

Start with WIN32K C34F2, C35DB and C369F. Their existing diversions begin at C34F1, C35DA and C369E. The selected prefixes are 1280FB, 12817B and 1281FB. PrepareWrite returns at 128127, 1281A7 and 128227.

Keep stock, direct, EAX11 and combined variants independent. Preserve the original helper, table ownership, relocalizations, memory access widths and the second read on mismatch. Check both IF entry states, GPR and live stack state, six arithmetic flags, and the MOV and JNE consumers.

Direct redirection avoids an intermediate NOP and JMP. EAX11 changes temporary EAX and ECX roles around failure points. A model that retries the same PC does not certify NT4's native handlers. The source-bound page-fault predicate also distinguishes IF0 faults and special conditions. Admission remains conditional until the required native consumers and recovery are established.

For NTOS XADD at 356D4, prefer the isolated suffix when studying the call boundary. The gap5 variant changed SF at that boundary in the retained counterexample. The fusion prototype occupies bytes owned during initialization. The isolated-suffix measurement stayed below its acceptance gate.

Continue user-mode work at CSRSRV 2179 with explicit EAX liveness and all required flags. Keep API return contracts separate. For MDL, use valid offset and lifetime assumptions and preserve zero-length arithmetic controls. For CAS64, distinguish specialized list operations, comparison and extended addition. A blocking lock changes progress guarantees.

Historical runners have expired deadlines and private paths. Prepare a new authorized directory and protocol for new execution. Keep originals, protected references, negative results, storage guards and exclusive VM ownership. Write checkpoints with input hashes, results, decisions and unresolved obligations.
