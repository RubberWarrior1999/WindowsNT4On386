# WindowsNT4On386

Experimental Windows NT 4.0 compatibility and optimization research for Intel 80386 processors. This repository preserves patch development, instruction audits, mathematical models, benchmark designs and engineering results from the project.

[Español](docs/README-ES.md) · [Research guide](docs/RESEARCH-GUIDE.md) · [Results](docs/RESULTS.md) · [Reproduction](docs/REPRODUCTION.md)

The [standalone ISO Builder release](https://github.com/RubberWarrior1999/WindowsNT4On386/releases/tag/iso-builder-v0.1.0) runs on modern Windows 10/11 x64 with Python, Tkinter and the source-dependent patch integrated. Choose only your exact supported NT4 source ISO; work/output paths are proposed automatically. [Application sources and build instructions](tools/nt4-iso-builder/STANDALONE.md) accompany the executable. The original Windows ISO is not distributed. Workstation has the experimental v25 profile; Server, Enterprise and Terminal Server remain pending media and validation.

The public edition focuses on the 386. Captured comparison profiles for other processor generations and mixed measurement reports have been excluded at the owner's request. Retained historical files keep their original bytes, source hashes and CPU identities. Instruction-set references explain which operations require compatibility implementations on the 386.

The code covers XADD, CMPXCHG, CMPXCHG8B, BSWAP, Interlocked contracts, EFLAGS, atomicity, CPU selection, memory validation, exceptions, code compaction, graphics, MDL and PFN lifetimes.

| Start here | Contents |
|---|---|
| [Engineering handoff](docs/HANDOFF.md) | Three priority WIN32K paths and pending obligations |
| [User-mode study](docs/USERMODE.md) | DLL instruction coverage and contextual arithmetic |
| [Benchmark protocol](docs/BENCHMARKS.md) | Private fixtures, controls and acceptance gates |
| [Research sources](research/) | Historical scripts, retained results and reports |
| [Evidence packs](archives/README.md) | Bulk mathematical evidence with member identities |
| [File catalog](catalog/SOURCE-FILES.csv) | Relative paths, sizes, SHA-256 and archive locations |
| [Scope exclusions](catalog/386-SCOPE-EXCLUSIONS.csv) | Excluded comparison artifacts and original hashes |

Run `python tools/verify_snapshot.py` with Python 3.11 or newer to verify the published snapshot. It reads the catalog and evidence packs without executing archived patchers or emulators.

Measurements describe specific Am386 fixtures in 86Box. They do not establish physical-silicon timing or a system-wide speedup. Functional equivalence, permissions, concurrency, lifetime, exception recovery and the first consumer of FLAGS remain separate engineering obligations.

Windows media, installed binaries, VM disks, RAM captures, runtime distributions and toolchains remain private dependencies. This is an experimental research archive, with no supported installation package. Follow the reproduction guide before using historical scripts.

Original project material uses the [MIT license](LICENSE) selected by the repository owner. Existing third-party notices retain their meaning. The license does not grant rights to Windows or other external dependencies.
