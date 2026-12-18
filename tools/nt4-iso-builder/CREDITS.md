# Credits and provenance

Maintained by RubberWarrior1999 with Codex assistance. Original application code uses the repository owner's MIT license.

The source/work/output workflow, shared window/CLI engine, immutable inputs, hashes, progress, checkpoints and readback follow the project's existing Win9xOn386 application. The NT4 backend is newly implemented for exact v25 image reconstruction. It uses Python's standard library, zlib and Tkinter; no third-party code or dependency distribution is bundled.

[Bob Pony's Win7on486](https://github.com/TheBobPony/Win7on486) inspired the offline input-ISO → compatibility adaptation → output-ISO workflow. Its README and the project's existing static review were consulted. This app does not copy its machine-code patches, WIM pipeline or ACPI implementation. The NT4 patch lineage and retained v25 bytes belong to the NT4 project and its external dependencies.

The integrated v2 delta depends on the exact supplied Windows baseline. It reuses original byte ranges and is included as a source-dependent patch resource; the Windows ISO is not included. Windows material is not relicensed under MIT. The offline Python runtime supplies Tkinter, zlib and other standard modules under their existing terms. The independent laboratory ISO review used the project's existing external pycdlib 1.21.0 installation, which is not required by or included in this app.
