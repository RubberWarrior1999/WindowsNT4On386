# Cambios adicionales / Additional patches

Estos cambios se distinguen del catálogo de instrucciones emuladas. / These changes are separate from the emulated-instruction catalog.

## GRLDR — disco auxiliar / auxiliary disk

| File offset | Original bytes | Patched bytes |
| --- | --- | --- |
| 0x4759 | `66 0f ca` | `e8 24 e3` |
| 0x2A80 | helper cave | `9c 86 f2 66 c1 ca 10 86 f2 9d c3` |

## OLEACCRC.DLL — v4b

| PE file offset | Original CheckSum bytes | Corrected bytes |
| --- | --- | --- |
| 0x108 | e3 08 01 00 | 20 2c 04 00 |

El CAB del CD se reemplaza; el DLL solo cambia este campo. / The CD CAB is replaced; only this field changes in the DLL.

## Winlogon — solo diagnóstico / diagnostic only

| VA | RVA | PE file offset | Original | Replacement | Probe RVA |
| --- | --- | --- | --- | --- | --- |
| 0x10068fb | 0x68FB | 0x68FB | ff1574e00101 | e9 00 c7 02 00 90 | 0x33000 |
| 0x1006923 | 0x6923 | 0x6923 | ff1578e00101 | e9 f7 c6 02 00 90 | 0x3301F |
| 0x10073e7 | 0x73E7 | 0x73E7 | ff1518e20101 | e9 67 bc 02 00 90 | 0x33053 |

Reboot hold: VA `0x1009409`, file offset `0x9409`: `ff 15 b4 e5 01 01` -> `eb fe 90 90 90 90`.

Las sondas llaman a las API originales; tabla VA 0x01033100, marcadores iniciales FE. No se incluyen en v12. / Probes call original APIs; table VA 0x01033100, initial FE markers. Not included in v12.

## CMOS y menú / CMOS and menu

Los cambios byte a byte de geometría están en [install-disk-cmos.json](../evidence/reports/install-disk-cmos.json). El menú y sus hashes antes/después están en [installed-nt-boot-fix.json](../evidence/reports/installed-nt-boot-fix.json). / Geometry changes and menu before/after hashes are retained in those reports.

## Kernel payload areas by manifest

| Version | Kernel | Shim RVA | Manifest shim bytes | Reloc RVA | COW wrapper RVA | VGA dispatcher RVA | SHA-256 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| v2 (v2c) | ntoskrnl.exe | 0xDBE40 | 41316 | 0xE5FC0 |  |  | 6ce9fbdc1259c6bb6c50611efb1f744c4d83c6e10a52deacadc0d77b9dc1e4f8 |
| v2 (v2c) | ntkrnlmp.exe | 0xE0300 | 19408 | 0xE4F00 |  |  | a14e71e5522073318bf5544fb93a0f46a940298c98c1e22f82c0ea4419314055 |
| v3 | ntoskrnl.exe | 0xDBE40 | 43385 | 0xE67C0 |  |  | af031e35c434dc911bebd9d6762785c35c39f83d1b149f17bee14ebb1bc77c1e |
| v3 | ntkrnlmp.exe | 0xE0300 | 21477 | 0xE5700 |  |  | 5cae9808f513851d3cca5bbe27346481a401a8bcff0f77f2a680c21b1300029c |
| v3b | ntoskrnl.exe | 0xDBE40 | 43707 | 0xE6900 |  |  | 5573e4003e45220fef1aee2155492fdc101f813021fdef0f4f6e0690fe36c9e4 |
| v3b | ntkrnlmp.exe | 0xE0300 | 21799 | 0xE5840 |  |  | 46b4aa0d3d1b39827259bc14e74413fac71b16b55fc78ab3849c18bd11c4c68a |
| v4 | ntoskrnl.exe | 0xDBE40 | 57248 | 0xE9E00 |  |  | 3a835baf97f59e89f45e0e1e17fa210c839478117efabc9e8a1a934827a7a722 |
| v4 | ntkrnlmp.exe | 0xE0300 | 35340 | 0xE8D40 |  |  | 21d9a00f2c990630fa57633e9da808b484166ceb8c58ece8d835eb3497d72e9d |
| v5 | ntoskrnl.exe | 0xDBE40 | 57920 | 0xEA080 |  |  | d85559f94299edf3ad0279352bd84f6817b955339e68c295210185dc882ae689 |
| v5 | ntkrnlmp.exe | 0xE0300 | 36012 | 0xE8FC0 |  |  | 254782536be9d4f32de2807168aa7a779607571258dbc9c208398b3c547d0a77 |
| v6 | ntoskrnl.exe | 0xDBE40 | 61287 | 0xEADC0 |  |  | fbb90641f935022601dfcc55e7219ee6351d6f37fdcffd08e67261d560704bf4 |
| v6 | ntkrnlmp.exe | 0xE0300 | 39379 | 0xE9D00 |  |  | f135048ce3178c6c00cc57a31bbf5307a8d35efcc64a4c9e0bad03af27b9a24f |
| v7 | ntoskrnl.exe | 0xDBE40 | 68932 | 0xECBC0 |  |  | b8e06b6e979c666a0ec762faad96acd8f2021b5d6b2da7f4c3b536ed77aed410 |
| v7 | ntkrnlmp.exe | 0xE0300 | 44240 | 0xEB000 |  |  | 4250ee9ce72983df697b4d46b6dd71fcfaa7cc691fc5a62ffbb342d91bf0052d |
| v8 | ntoskrnl.exe | 0xDBE40 | 72251 | 0xED880 |  |  | 485167765d65ec666e349bafa7925ba24de8ce4d6c9d2ef7e77d10ecf63b21df |
| v8 | ntkrnlmp.exe | 0xE0300 | 47559 | 0xEBD00 |  |  | 6cc0e6d3f284b340c225c17e5cd2d17a766aea8d48a4be71c2aa1f26b229d95e |
| v9 | ntoskrnl.exe | 0xDBE40 | 75870 | 0xEE6C0 |  |  | df3abce5ae91aabcad749bb087b4ea6c63741dd0345d8de76dc318e76997025a |
| v9 | ntkrnlmp.exe | 0xE0300 | 51178 | 0xECB00 |  |  | fb2b4a541a5ce045d7f1ec7a82d77caf37c5136363d3d4dad51281fd56a6f97c |
| v10 | ntoskrnl.exe | 0xDBE40 | 76058 | 0xEE780 | 0xEE6C0 |  | 3aa8be7e7ad7d66b197dc880e21d20964d3b06982324718d123bff3e9e649582 |
| v10 | ntkrnlmp.exe | 0xE0300 | 51354 | 0xECBC0 | 0xECB00 |  | 612b3599a79936b67dc3f05adbf4397d3def65c1a98208aa481c1230897612fb |
| v11 | ntoskrnl.exe | 0xDBE40 | 92570 | 0xF2800 | 0xF2740 |  | 38ee95fe0d093ad97c3909f9155f6ace7f923ce1b409739b81675c5059d2a8ee |
| v11 | ntkrnlmp.exe | 0xE0300 | 62106 | 0xEF5C0 | 0xEF500 |  | 3de8fed28828d31f990b5ad4b45f0e37cd50c417f7c25d53d3f87eb6e0c88c83 |
| v12 | ntoskrnl.exe | 0xDBE40 | 92570 | 0xF2B40 | 0xF2740 | 0xF2800 | 68bc421fe4aa1e3cc72eb5a6bda51b811da507b56189f523e0b8a71cec1af357 |
| v12 | ntkrnlmp.exe | 0xE0300 | 62106 | 0xEF900 | 0xEF500 | 0xEF5C0 | 769ffa30a978a30e226ffbccb7372dc48a77123609d2fb24ee164334bbf7aef1 |

Manifest shim size is its recorded region, not the whole file. v12 retains that region and adds a separate 832-byte VGA dispatcher. COW code is 154 bytes within a 192-byte allocation.
