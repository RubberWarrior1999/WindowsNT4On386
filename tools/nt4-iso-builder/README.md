# WindowsNT4On386 ISO Builder

Standalone Windows 10/11 x64 app and shared Python/GUI engine for the exact experimental Workstation v25 ISO. Python, Tkinter, profiles and the source-dependent patch resource are included in the EXE. [Español](README.es.md) · [Standalone instructions](STANDALONE.md) · [Credits](CREDITS.md)

## Use

Download and open the win-x64.exe from the GitHub release. Select your original ISO and click Create ISO. The app fills unique work and output paths under Downloads; these paths remain editable. No external patch file, Python installation, pip package or network download is needed at runtime.

The accepted source is the project's exact English NT4ALIVE SP6 ISO, 516427776 bytes, SHA-256 e2717fd1182c7a00c32001ebb0f769b49fdf66a72a2b3984c2198ad4de719a2a. The original ISO is not included. This identity describes the laboratory baseline; it does not certify vendor authenticity or support arbitrary retail, Server, localized or other SP6/SP6a media.

Workstation has the experimental v25 profile. Server, Enterprise and Terminal Server are pending their own media and validation; their build controls remain disabled. See EDITION-READINESS.md. Performance-R53 and later installed-system experiments are outside this image profile.

## Construction

The integrated v2 delta copies unchanged source ranges and applies bounded, hashed XOR differences against explicitly referenced original bytes. Added image blocks also reference the original ISO; they are not decoded against an implicit zero-filled base. The resource generator chooses source ranges to reduce repeated data. The input hash, resource hash, block bounds, output hash and boot metadata are checked.

The resulting image is exactly 554196992 bytes with SHA-256 09288cce5a0bb1740696f112a55bfe95eb7682df040ebeb06170c07365ec0606. It preserves v25 CAB streams, component bytes, names, metadata and UP/MP variants without recompressing Windows files. It is fully read back before finalizing; the volume sizes, El Torito catalog and loaded image are independently checked. Original ISO bytes remain unchanged. No guest executables are run and no installed disk or host registry is edited.

The app retains a 35 GB free-space guard and 25 GiB reserve. New output/work paths are mandatory. Failures preserve their .partial file, state and log; completed outputs get build JSON and SHA-256 sidecars. A failed run never silently overwrites another image. Verify a completed partial before recovering it under a new name.

## Source and CLI

Python 3.11+ and Tkinter are needed only when running these sources. From this folder:

```powershell
python -B -X utf8 build_iso.py --gui
python -B -X utf8 build_iso.py --source original.iso
python -B -X utf8 build_iso.py --source original.iso --work new-work --output new.iso
python -B -X utf8 build_iso.py --verify new.iso --report new-report.json
python -B build_iso.py --list-profiles
```

The source distribution includes the same hash-bound resource under resources/. The private v1 package from the earlier app is not required by this version. CLI --patch remains an advanced override, subject to the current profile's exact package identity; it cannot enable a different edition.

For EXE builds, use the pinned requirements-build.txt and build_exe.py on Windows x64. The compiler validates and embeds the resource. make_resource.py can reproduce the resource from both exact qualified input images; it refuses other source/output hashes. The app itself needs only the original input ISO.

## Qualification

Run python -B -m unittest -v test_builder test_editions test_standalone test_integrated. The small generated fixtures mock disk capacity only inside their tests; production storage checks remain unchanged. The frozen runtime is also exercised with no Python on PATH, a hidden native window and its internal worker. Real-image construction is checked locally against the exact retained v25. CI tests do not use a Windows ISO.

See STATUS.json, BUILD-INFO.json and RUNTIME-VERIFICATION.json for their respective evidence. These checks do not establish a new NT4 guest boot, clean install, physical hardware or long-term stability result. The app remains experimental. Original code uses MIT; external runtime licenses are included with the release. Windows media is not distributed or relicensed.
