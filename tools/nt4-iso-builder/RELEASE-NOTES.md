## WindowsNT4On386 ISO Builder — integrated patch update

Download the win-x64.exe and run it on modern Windows 10/11 x64. Python, Tkinter and the verified patch resource are now embedded.

**Choose only your original ISO.** Work/output paths are proposed automatically and remain editable. No external .nt4patch or Python installation is required.

The accepted input remains the exact English NT4ALIVE SP6 baseline in the profile. It is not included in the release. The integrated source-referenced delta reproduces the exact experimental Workstation v25 image. It reuses original source ranges for modified and added blocks, preserving output hashes, CAB streams and boot data.

Server, Enterprise and Terminal Server remain pending media/validation and disabled. Performance-R53 and later installed-system experiments are outside this profile.

The original media stays unchanged. Storage guards, bounded delta checks, complete readback, partial-file recovery and logs remain enabled. The EXE is tested with Python absent from PATH, a generated image and hidden GUI worker. Local full-image construction must match retained v25; public CI does not use a Windows ISO.

Assets include EXE, matching sources and source-dependent resource, SHA-256 sums, build provenance, runtime verification and licenses. This update replaces the previous release assets; privately verified prior copies are retained. Main and the tag share the single consolidated commit. No new guest installation, hardware qualification or stability claim is made.
