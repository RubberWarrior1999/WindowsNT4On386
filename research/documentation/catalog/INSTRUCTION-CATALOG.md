# Catálogo completo / Complete catalog

RVA = dirección relativa a la imagen / image-relative address. File offset = desplazamiento dentro del PE / offset inside PE.
VA is the preferred image address; NTFS, WIN32K and VGA are matched at their actual loaded base. Bytes remain in the DLL/driver; the kernel emulates the instruction on #UD.
Las listas de manifiesto empiezan en v2c para v2; los prototipos v2/v2b se describen por sus ISO reales en kernel-layouts.json. / The saved v2 manifest represents v2c, not the earlier layouts.

## csrsrv.dll (11)

| RVA | File offset | Preferred VA | Bytes | Instruction | First version | Variant/function |
| --- | --- | --- | --- | --- | --- | --- |
| 0x2179 | 0x2179 | 0x5FF92179 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v9 |   |
| 0x21C6 | 0x21C6 | 0x5FF921C6 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v9 |   |
| 0x21DA | 0x21DA | 0x5FF921DA | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v9 |   |
| 0x2211 | 0x2211 | 0x5FF92211 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v9 |   |
| 0x2225 | 0x2225 | 0x5FF92225 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v9 |   |
| 0x22EE | 0x22EE | 0x5FF922EE | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v9 |   |
| 0x2302 | 0x2302 | 0x5FF92302 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v9 |   |
| 0x248B | 0x248B | 0x5FF9248B | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v9 |   |
| 0x2568 | 0x2568 | 0x5FF92568 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v9 |   |
| 0x2702 | 0x2702 | 0x5FF92702 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v9 |   |
| 0x2835 | 0x2835 | 0x5FF92835 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v9 |   |

## kernel32.dll (10)

| RVA | File offset | Preferred VA | Bytes | Instruction | First version | Variant/function |
| --- | --- | --- | --- | --- | --- | --- |
| 0x5119 | 0x5119 | 0x77F05119 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v6 | cd InterlockedIncrement |
| 0x511A | 0x511A | 0x77F0511A | `0fc101` | `xadd dword ptr [ecx], eax` | v6 | up InterlockedIncrement |
| 0x512D | 0x512D | 0x77F0512D | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v6 | cd InterlockedDecrement |
| 0x512E | 0x512E | 0x77F0512E | `0fc101` | `xadd dword ptr [ecx], eax` | v6 | up InterlockedDecrement |
| 0x5142 | 0x5142 | 0x77F05142 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | v6 | cd InterlockedExchange |
| 0x5143 | 0x5143 | 0x77F05143 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v6 | up InterlockedExchange |
| 0x5158 | 0x5158 | 0x77F05158 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | v6 | cd InterlockedCompareExchange |
| 0x5159 | 0x5159 | 0x77F05159 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v6 | up InterlockedCompareExchange |
| 0x5168 | 0x5168 | 0x77F05168 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v6 | cd InterlockedExchangeAdd |
| 0x5169 | 0x5169 | 0x77F05169 | `0fc101` | `xadd dword ptr [ecx], eax` | v6 | up InterlockedExchangeAdd |

## ntdll.dll (9)

| RVA | File offset | Preferred VA | Bytes | Instruction | First version | Variant/function |
| --- | --- | --- | --- | --- | --- | --- |
| 0x5440 | 0x5440 | 0x77F65440 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v3 |   |
| 0x54A9 | 0x54A9 | 0x77F654A9 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v3 |   |
| 0x768D | 0x768D | 0x77F6768D | `f00fb14a04` | `lock cmpxchg dword ptr [edx + 4], ecx` | v3 |   |
| 0x768E | 0x768E | 0x77F6768E | `0fb14a04` | `cmpxchg dword ptr [edx + 4], ecx` | v5 | up  |
| 0x7716 | 0x7716 | 0x77F67716 | `f00fb15104` | `lock cmpxchg dword ptr [ecx + 4], edx` | v3 |   |
| 0x7717 | 0x7717 | 0x77F67717 | `0fb15104` | `cmpxchg dword ptr [ecx + 4], edx` | v5 | up  |
| 0xCD56 | 0xCD56 | 0x77F6CD56 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v3 |   |
| 0xCD80 | 0xCD80 | 0x77F6CD80 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v3 |   |
| 0xCDC4 | 0xCDC4 | 0x77F6CDC4 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | v3 |   |

## ntfs.sys (62)

| RVA | File offset | Preferred VA | Bytes | Instruction | First version | Variant/function |
| --- | --- | --- | --- | --- | --- | --- |
| 0x767 | 0x767 | 0x10767 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x77D | 0x77D | 0x1077D | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x790 | 0x790 | 0x10790 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x7BA | 0x7BA | 0x107BA | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x7CF | 0x7CF | 0x107CF | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0xA77 | 0xA77 | 0x10A77 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0xA8A | 0xA8A | 0x10A8A | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0xA9D | 0xA9D | 0x10A9D | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0xADD | 0xADD | 0x10ADD | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0xAF2 | 0xAF2 | 0x10AF2 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0xBF3 | 0xBF3 | 0x10BF3 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0xD4E | 0xD4E | 0x10D4E | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0xDDB | 0xDDB | 0x10DDB | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0xDFE | 0xDFE | 0x10DFE | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0xE30 | 0xE30 | 0x10E30 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0xE53 | 0xE53 | 0x10E53 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x5EE9 | 0x5EE9 | 0x15EE9 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0xB57C | 0xB57C | 0x1B57C | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0xBA54 | 0xBA54 | 0x1BA54 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0xDF5A | 0xDF5A | 0x1DF5A | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0xED96 | 0xED96 | 0x1ED96 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x10D11 | 0x10D11 | 0x20D11 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x1A3DD | 0x1A3DD | 0x2A3DD | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x1A739 | 0x1A739 | 0x2A739 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x1CD6F | 0x1CD6F | 0x2CD6F | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x1CDA7 | 0x1CDA7 | 0x2CDA7 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x1F305 | 0x1F305 | 0x2F305 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x1F400 | 0x1F400 | 0x2F400 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x2BB3C | 0x2BB3C | 0x3BB3C | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x2E22E | 0x2E22E | 0x3E22E | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x2E250 | 0x2E250 | 0x3E250 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x2E573 | 0x2E573 | 0x3E573 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x2F4CC | 0x2F4CC | 0x3F4CC | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x2F4FD | 0x2F4FD | 0x3F4FD | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x32F0C | 0x32F0C | 0x42F0C | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x32F6A | 0x32F6A | 0x42F6A | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x33012 | 0x33012 | 0x43012 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x33031 | 0x33031 | 0x43031 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x3343E | 0x3343E | 0x4343E | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x385BF | 0x385BF | 0x485BF | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x38610 | 0x38610 | 0x48610 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x3F1A8 | 0x3F1A8 | 0x4F1A8 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x3F1F2 | 0x3F1F2 | 0x4F1F2 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x45190 | 0x45190 | 0x55190 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x453C8 | 0x453C8 | 0x553C8 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x453E7 | 0x453E7 | 0x553E7 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x45B8C | 0x45B8C | 0x55B8C | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x48A99 | 0x48A99 | 0x58A99 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x48BB8 | 0x48BB8 | 0x58BB8 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x48D71 | 0x48D71 | 0x58D71 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x48ED7 | 0x48ED7 | 0x58ED7 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x48F1E | 0x48F1E | 0x58F1E | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x49091 | 0x49091 | 0x59091 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x4915A | 0x4915A | 0x5915A | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x491EC | 0x491EC | 0x591EC | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x4920E | 0x4920E | 0x5920E | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x49548 | 0x49548 | 0x59548 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x49610 | 0x49610 | 0x59610 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x4965D | 0x4965D | 0x5965D | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x525C1 | 0x525C1 | 0x625C1 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x52602 | 0x52602 | 0x62602 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |
| 0x52667 | 0x52667 | 0x62667 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v4 |   |

## ntkrnlmp.exe (91)

| RVA | File offset | Preferred VA | Bytes | Instruction | First version | Variant/function |
| --- | --- | --- | --- | --- | --- | --- |
| 0x2A27 | 0x2A27 | 0x80102A27 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x571D | 0x571D | 0x8010571D | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xB20D | 0xB20D | 0x8010B20D | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xBE48 | 0xBE48 | 0x8010BE48 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xBE9C | 0xBE9C | 0x8010BE9C | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xC0EA | 0xC0EA | 0x8010C0EA | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xF721 | 0xF721 | 0x8010F721 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xFC97 | 0xFC97 | 0x8010FC97 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x1091D | 0x1091D | 0x8011091D | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x10A5E | 0x10A5E | 0x80110A5E | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x11836 | 0x11836 | 0x80111836 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x11C29 | 0x11C29 | 0x80111C29 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x121C0 | 0x121C0 | 0x801121C0 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x121D6 | 0x121D6 | 0x801121D6 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x15C1B | 0x15C1B | 0x80115C1B | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x17712 | 0x17712 | 0x80117712 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x17878 | 0x17878 | 0x80117878 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x1BF81 | 0x1BF81 | 0x8011BF81 | `f00fb196a4040000` | `lock cmpxchg dword ptr [esi + 0x4a4], edx` | v2c (saved v2) |   |
| 0x1FCFA | 0x1FCFA | 0x8011FCFA | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x23BFF | 0x23BFF | 0x80123BFF | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x240E2 | 0x240E2 | 0x801240E2 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x30FB8 | 0x30FB8 | 0x80130FB8 | `0f0138` | `invlpg byte ptr [eax]` | v2c (saved v2) |   |
| 0x37EC5 | 0x37EC5 | 0x80137EC5 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x380E6 | 0x380E6 | 0x801380E6 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x381CA | 0x381CA | 0x801381CA | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x38233 | 0x38233 | 0x80138233 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x3826D | 0x3826D | 0x8013826D | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x382AB | 0x382AB | 0x801382AB | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x382D0 | 0x382D0 | 0x801382D0 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x3949D | 0x3949D | 0x8013949D | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x397D6 | 0x397D6 | 0x801397D6 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x39C73 | 0x39C73 | 0x80139C73 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x3A1B9 | 0x3A1B9 | 0x8013A1B9 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x3A235 | 0x3A235 | 0x8013A235 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x3A2C0 | 0x3A2C0 | 0x8013A2C0 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x3A3CE | 0x3A3CE | 0x8013A3CE | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x3AE78 | 0x3AE78 | 0x8013AE78 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x3AE8B | 0x3AE8B | 0x8013AE8B | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x3AF17 | 0x3AF17 | 0x8013AF17 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x3AFA1 | 0x3AFA1 | 0x8013AFA1 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x3C467 | 0x3C467 | 0x8013C467 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x41311 | 0x41311 | 0x80141311 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x4131D | 0x4131D | 0x8014131D | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x41328 | 0x41328 | 0x80141328 | `f00fb111` | `lock cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x4139C | 0x4139C | 0x8014139C | `f00fc111` | `lock xadd dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x46628 | 0x46628 | 0x80146628 | `0f013a` | `invlpg byte ptr [edx]` | v2c (saved v2) |   |
| 0x57AB8 | 0x57AB8 | 0x80157AB8 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x57AE6 | 0x57AE6 | 0x80157AE6 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x5E7E7 | 0x5E7E7 | 0x8015E7E7 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x663DD | 0x663DD | 0x801663DD | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x66E0F | 0x66E0F | 0x80166E0F | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x6A473 | 0x6A473 | 0x8016A473 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x7309F | 0x7309F | 0x8017309F | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x730F2 | 0x730F2 | 0x801730F2 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x73129 | 0x73129 | 0x80173129 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x734B2 | 0x734B2 | 0x801734B2 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x7441E | 0x7441E | 0x8017441E | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x78C00 | 0x78C00 | 0x80178C00 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x78E90 | 0x78E90 | 0x80178E90 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x7B026 | 0x7B026 | 0x8017B026 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x7B9D5 | 0x7B9D5 | 0x8017B9D5 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x7C076 | 0x7C076 | 0x8017C076 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x7C83D | 0x7C83D | 0x8017C83D | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x7CC6A | 0x7CC6A | 0x8017CC6A | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x7CF77 | 0x7CF77 | 0x8017CF77 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x7D6A8 | 0x7D6A8 | 0x8017D6A8 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x867B7 | 0x867B7 | 0x801867B7 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x93665 | 0x93665 | 0x80193665 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x9392C | 0x9392C | 0x8019392C | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x93A19 | 0x93A19 | 0x80193A19 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x93C21 | 0x93C21 | 0x80193C21 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x93C55 | 0x93C55 | 0x80193C55 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x93D70 | 0x93D70 | 0x80193D70 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x93DA4 | 0x93DA4 | 0x80193DA4 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x96E02 | 0x96E02 | 0x80196E02 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x97166 | 0x97166 | 0x80197166 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x9719D | 0x9719D | 0x8019719D | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x9AD77 | 0x9AD77 | 0x8019AD77 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x9B084 | 0x9B084 | 0x8019B084 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x9B46E | 0x9B46E | 0x8019B46E | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x9B47E | 0x9B47E | 0x8019B47E | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x9C9F3 | 0x9C9F3 | 0x8019C9F3 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x9CA0C | 0x9CA0C | 0x8019CA0C | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x9CA36 | 0x9CA36 | 0x8019CA36 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xA0C70 | 0xA0C70 | 0x801A0C70 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xA7501 | 0xA7501 | 0x801A7501 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xA7566 | 0xA7566 | 0x801A7566 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xA81ED | 0xA81ED | 0x801A81ED | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xCF7E9 | 0xCF7E9 | 0x801CF7E9 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xD0F7F | 0xD0F7F | 0x801D0F7F | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xD7A74 | 0xD7A74 | 0x801D7A74 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v2c (saved v2) |   |

## ntoskrnl.exe (198)

| RVA | File offset | Preferred VA | Bytes | Instruction | First version | Variant/function |
| --- | --- | --- | --- | --- | --- | --- |
| 0x2656 | 0x2656 | 0x80102656 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x5037 | 0x5037 | 0x80105037 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x5204 | 0x5204 | 0x80105204 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x7BFD | 0x7BFD | 0x80107BFD | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0xA5EB | 0xA5EB | 0x8010A5EB | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xB204 | 0xB204 | 0x8010B204 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xB258 | 0xB258 | 0x8010B258 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xB478 | 0xB478 | 0x8010B478 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xD3CB | 0xD3CB | 0x8010D3CB | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0xE8DD | 0xE8DD | 0x8010E8DD | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0xE917 | 0xE917 | 0x8010E917 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0xE9CA | 0xE9CA | 0x8010E9CA | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xEEFE | 0xEEFE | 0x8010EEFE | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0xEF41 | 0xEF41 | 0x8010EF41 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xF5F8 | 0xF5F8 | 0x8010F5F8 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0xF815 | 0xF815 | 0x8010F815 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0xF88A | 0xF88A | 0x8010F88A | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0xF8F1 | 0xF8F1 | 0x8010F8F1 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0xFBA9 | 0xFBA9 | 0x8010FBA9 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xFBE9 | 0xFBE9 | 0x8010FBE9 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0xFCEE | 0xFCEE | 0x8010FCEE | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xFD2C | 0xFD2C | 0x8010FD2C | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0xFEC3 | 0xFEC3 | 0x8010FEC3 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x10078 | 0x10078 | 0x80110078 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x10191 | 0x10191 | 0x80110191 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x1032F | 0x1032F | 0x8011032F | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x104B4 | 0x104B4 | 0x801104B4 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x10622 | 0x10622 | 0x80110622 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x106D6 | 0x106D6 | 0x801106D6 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x10790 | 0x10790 | 0x80110790 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x1085E | 0x1085E | 0x8011085E | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x1092F | 0x1092F | 0x8011092F | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x10AD5 | 0x10AD5 | 0x80110AD5 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x10B01 | 0x10B01 | 0x80110B01 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x10B2C | 0x10B2C | 0x80110B2C | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x10BEC | 0x10BEC | 0x80110BEC | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x10EFE | 0x10EFE | 0x80110EFE | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x11487 | 0x11487 | 0x80111487 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x1149C | 0x1149C | 0x8011149C | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x11DFB | 0x11DFB | 0x80111DFB | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x11F5A | 0x11F5A | 0x80111F5A | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x13C31 | 0x13C31 | 0x80113C31 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x13CF7 | 0x13CF7 | 0x80113CF7 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x14221 | 0x14221 | 0x80114221 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x142F9 | 0x142F9 | 0x801142F9 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x14DD8 | 0x14DD8 | 0x80114DD8 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x154F5 | 0x154F5 | 0x801154F5 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x155C3 | 0x155C3 | 0x801155C3 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x155E5 | 0x155E5 | 0x801155E5 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x166C8 | 0x166C8 | 0x801166C8 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x16804 | 0x16804 | 0x80116804 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x1DDFE | 0x1DDFE | 0x8011DDFE | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x1F0AD | 0x1F0AD | 0x8011F0AD | `0f0138` | `invlpg byte ptr [eax]` | v2c (saved v2) |   |
| 0x1FED1 | 0x1FED1 | 0x8011FED1 | `0f0138` | `invlpg byte ptr [eax]` | v2c (saved v2) |   |
| 0x1FEEA | 0x1FEEA | 0x8011FEEA | `0f0138` | `invlpg byte ptr [eax]` | v2c (saved v2) |   |
| 0x21B7A | 0x21B7A | 0x80121B7A | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x22028 | 0x22028 | 0x80122028 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x24589 | 0x24589 | 0x80124589 | `0f0138` | `invlpg byte ptr [eax]` | v2c (saved v2) |   |
| 0x256FC | 0x256FC | 0x801256FC | `0f0138` | `invlpg byte ptr [eax]` | v2c (saved v2) |   |
| 0x29126 | 0x29126 | 0x80129126 | `0f0138` | `invlpg byte ptr [eax]` | v2c (saved v2) |   |
| 0x29870 | 0x29870 | 0x80129870 | `0f0138` | `invlpg byte ptr [eax]` | v2c (saved v2) |   |
| 0x2B572 | 0x2B572 | 0x8012B572 | `0f0138` | `invlpg byte ptr [eax]` | v2c (saved v2) |   |
| 0x2BB9F | 0x2BB9F | 0x8012BB9F | `0f0138` | `invlpg byte ptr [eax]` | v2c (saved v2) |   |
| 0x2D4EA | 0x2D4EA | 0x8012D4EA | `0f0138` | `invlpg byte ptr [eax]` | v2c (saved v2) |   |
| 0x2F158 | 0x2F158 | 0x8012F158 | `0f0138` | `invlpg byte ptr [eax]` | v2c (saved v2) |   |
| 0x2F467 | 0x2F467 | 0x8012F467 | `0f0138` | `invlpg byte ptr [eax]` | v2c (saved v2) |   |
| 0x2F49A | 0x2F49A | 0x8012F49A | `0f0138` | `invlpg byte ptr [eax]` | v2c (saved v2) |   |
| 0x3009D | 0x3009D | 0x8013009D | `0f0138` | `invlpg byte ptr [eax]` | v2c (saved v2) |   |
| 0x300F2 | 0x300F2 | 0x801300F2 | `0f0138` | `invlpg byte ptr [eax]` | v2c (saved v2) |   |
| 0x3096A | 0x3096A | 0x8013096A | `0f0138` | `invlpg byte ptr [eax]` | v2c (saved v2) |   |
| 0x352CD | 0x352CD | 0x801352CD | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x354ED | 0x354ED | 0x801354ED | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x355D0 | 0x355D0 | 0x801355D0 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x35638 | 0x35638 | 0x80135638 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x35671 | 0x35671 | 0x80135671 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x356AF | 0x356AF | 0x801356AF | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x356D4 | 0x356D4 | 0x801356D4 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x36881 | 0x36881 | 0x80136881 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x36BBA | 0x36BBA | 0x80136BBA | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x37057 | 0x37057 | 0x80137057 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x37585 | 0x37585 | 0x80137585 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x37601 | 0x37601 | 0x80137601 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x3768A | 0x3768A | 0x8013768A | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x37796 | 0x37796 | 0x80137796 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x381EA | 0x381EA | 0x801381EA | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x381FC | 0x381FC | 0x801381FC | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x38287 | 0x38287 | 0x80138287 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x38311 | 0x38311 | 0x80138311 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x397D5 | 0x397D5 | 0x801397D5 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x3E3A6 | 0x3E3A6 | 0x8013E3A6 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x3E3B1 | 0x3E3B1 | 0x8013E3B1 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x3E3BD | 0x3E3BD | 0x8013E3BD | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x3E3C8 | 0x3E3C8 | 0x8013E3C8 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x3E420 | 0x3E420 | 0x8013E420 | `0fc111` | `xadd dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x43280 | 0x43280 | 0x80143280 | `0f013a` | `invlpg byte ptr [edx]` | v2c (saved v2) |   |
| 0x53E42 | 0x53E42 | 0x80153E42 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x53E6F | 0x53E6F | 0x80153E6F | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x54491 | 0x54491 | 0x80154491 | `0f0138` | `invlpg byte ptr [eax]` | v2c (saved v2) |   |
| 0x55A01 | 0x55A01 | 0x80155A01 | `0f0138` | `invlpg byte ptr [eax]` | v2c (saved v2) |   |
| 0x5A967 | 0x5A967 | 0x8015A967 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x6252D | 0x6252D | 0x8016252D | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x62F59 | 0x62F59 | 0x80162F59 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x65D65 | 0x65D65 | 0x80165D65 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x65E3C | 0x65E3C | 0x80165E3C | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x664A7 | 0x664A7 | 0x801664A7 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x66520 | 0x66520 | 0x80166520 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x665DF | 0x665DF | 0x801665DF | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x66603 | 0x66603 | 0x80166603 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x66827 | 0x66827 | 0x80166827 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x66989 | 0x66989 | 0x80166989 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x66A01 | 0x66A01 | 0x80166A01 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x6AE9E | 0x6AE9E | 0x8016AE9E | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6B59F | 0x6B59F | 0x8016B59F | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6B921 | 0x6B921 | 0x8016B921 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6BD1C | 0x6BD1C | 0x8016BD1C | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6C192 | 0x6C192 | 0x8016C192 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6C68F | 0x6C68F | 0x8016C68F | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6CA47 | 0x6CA47 | 0x8016CA47 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6CE9C | 0x6CE9C | 0x8016CE9C | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6CF4F | 0x6CF4F | 0x8016CF4F | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6D034 | 0x6D034 | 0x8016D034 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6D30A | 0x6D30A | 0x8016D30A | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6D405 | 0x6D405 | 0x8016D405 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6D5D5 | 0x6D5D5 | 0x8016D5D5 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6D6B6 | 0x6D6B6 | 0x8016D6B6 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6DB0A | 0x6DB0A | 0x8016DB0A | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6DBFF | 0x6DBFF | 0x8016DBFF | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6DD9B | 0x6DD9B | 0x8016DD9B | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6DE7E | 0x6DE7E | 0x8016DE7E | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6E160 | 0x6E160 | 0x8016E160 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6E63D | 0x6E63D | 0x8016E63D | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6E6DC | 0x6E6DC | 0x8016E6DC | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6E7D2 | 0x6E7D2 | 0x8016E7D2 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6E860 | 0x6E860 | 0x8016E860 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6ED97 | 0x6ED97 | 0x8016ED97 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6EE4F | 0x6EE4F | 0x8016EE4F | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6EF16 | 0x6EF16 | 0x8016EF16 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6EFAC | 0x6EFAC | 0x8016EFAC | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6F269 | 0x6F269 | 0x8016F269 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x6F288 | 0x6F288 | 0x8016F288 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6F2C0 | 0x6F2C0 | 0x8016F2C0 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x6F2F6 | 0x6F2F6 | 0x8016F2F6 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x6F330 | 0x6F330 | 0x8016F330 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6F434 | 0x6F434 | 0x8016F434 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x6F688 | 0x6F688 | 0x8016F688 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x70368 | 0x70368 | 0x80170368 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x70600 | 0x70600 | 0x80170600 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x70624 | 0x70624 | 0x80170624 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x7078C | 0x7078C | 0x8017078C | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x709B3 | 0x709B3 | 0x801709B3 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x70BAF | 0x70BAF | 0x80170BAF | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x70CFB | 0x70CFB | 0x80170CFB | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x70D87 | 0x70D87 | 0x80170D87 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x71481 | 0x71481 | 0x80171481 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x73E3B | 0x73E3B | 0x80173E3B | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x746E9 | 0x746E9 | 0x801746E9 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x74D71 | 0x74D71 | 0x80174D71 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x74E2D | 0x74E2D | 0x80174E2D | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x74E98 | 0x74E98 | 0x80174E98 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x74EF6 | 0x74EF6 | 0x80174EF6 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x7500E | 0x7500E | 0x8017500E | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x750CA | 0x750CA | 0x801750CA | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x750E9 | 0x750E9 | 0x801750E9 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x75258 | 0x75258 | 0x80175258 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v2c (saved v2) |   |
| 0x77270 | 0x77270 | 0x80177270 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x77C1D | 0x77C1D | 0x80177C1D | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x782BC | 0x782BC | 0x801782BC | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x78A81 | 0x78A81 | 0x80178A81 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x78EAC | 0x78EAC | 0x80178EAC | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x791B9 | 0x791B9 | 0x801791B9 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x798E8 | 0x798E8 | 0x801798E8 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x8299D | 0x8299D | 0x8018299D | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x8F855 | 0x8F855 | 0x8018F855 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x8FB1C | 0x8FB1C | 0x8018FB1C | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x8FC07 | 0x8FC07 | 0x8018FC07 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x8FE0F | 0x8FE0F | 0x8018FE0F | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x8FE42 | 0x8FE42 | 0x8018FE42 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x8FF5C | 0x8FF5C | 0x8018FF5C | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x8FF8F | 0x8FF8F | 0x8018FF8F | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x92FEE | 0x92FEE | 0x80192FEE | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x93350 | 0x93350 | 0x80193350 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x93386 | 0x93386 | 0x80193386 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x96F63 | 0x96F63 | 0x80196F63 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x9726E | 0x9726E | 0x8019726E | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x97657 | 0x97657 | 0x80197657 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x97666 | 0x97666 | 0x80197666 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x98BDB | 0x98BDB | 0x80198BDB | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x98BF3 | 0x98BF3 | 0x80198BF3 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x98C1C | 0x98C1C | 0x80198C1C | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0x9CE4A | 0x9CE4A | 0x8019CE4A | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xA36CF | 0xA36CF | 0x801A36CF | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xA3732 | 0xA3732 | 0x801A3732 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xA43B9 | 0xA43B9 | 0x801A43B9 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xCB805 | 0xCB805 | 0x801CB805 | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |
| 0xCEB73 | 0xCEB73 | 0x801CEB73 | `0f0138` | `invlpg byte ptr [eax]` | v2c (saved v2) |   |
| 0xD039F | 0xD039F | 0x801D039F | `0f0138` | `invlpg byte ptr [eax]` | v2c (saved v2) |   |
| 0xD0C5C | 0xD0C5C | 0x801D0C5C | `0f0138` | `invlpg byte ptr [eax]` | v2c (saved v2) |   |
| 0xD367C | 0xD367C | 0x801D367C | `0fc101` | `xadd dword ptr [ecx], eax` | v2c (saved v2) |   |

## vga.dll (13)

| RVA | File offset | Preferred VA | Bytes | Instruction | First version | Variant/function |
| --- | --- | --- | --- | --- | --- | --- |
| 0x7E26 | 0x7E26 | 0x5FF77E26 | `0fca` | `bswap edx` | v12 |   |
| 0x7E2F | 0x7E2F | 0x5FF77E2F | `0fca` | `bswap edx` | v12 |   |
| 0x8F21 | 0x8F21 | 0x5FF78F21 | `0fc8` | `bswap eax` | v12 |   |
| 0x8F26 | 0x8F26 | 0x5FF78F26 | `0fca` | `bswap edx` | v12 |   |
| 0x8F34 | 0x8F34 | 0x5FF78F34 | `0fc8` | `bswap eax` | v12 |   |
| 0x8F39 | 0x8F39 | 0x5FF78F39 | `0fca` | `bswap edx` | v12 |   |
| 0x8F47 | 0x8F47 | 0x5FF78F47 | `0fca` | `bswap edx` | v12 |   |
| 0x8F60 | 0x8F60 | 0x5FF78F60 | `0fca` | `bswap edx` | v12 |   |
| 0x8F71 | 0x8F71 | 0x5FF78F71 | `0fc8` | `bswap eax` | v12 |   |
| 0x8F76 | 0x8F76 | 0x5FF78F76 | `0fca` | `bswap edx` | v12 |   |
| 0x8F84 | 0x8F84 | 0x5FF78F84 | `0fc8` | `bswap eax` | v12 |   |
| 0x8F89 | 0x8F89 | 0x5FF78F89 | `0fca` | `bswap edx` | v12 |   |
| 0x8F97 | 0x8F97 | 0x5FF78F97 | `0fca` | `bswap edx` | v12 |   |

## win32k.sys (15)

| RVA | File offset | Preferred VA | Bytes | Instruction | First version | Variant/function |
| --- | --- | --- | --- | --- | --- | --- |
| 0x19680 | 0x19680 | 0xA0019680 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v8 |   |
| 0x25C13 | 0x25C13 | 0xA0025C13 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v8 |   |
| 0x40E78 | 0x40E78 | 0xA0040E78 | `0fc8` | `bswap eax` | v8 |   |
| 0x40E7A | 0x40E7A | 0xA0040E7A | `0fca` | `bswap edx` | v8 |   |
| 0x40E9B | 0x40E9B | 0xA0040E9B | `0fc8` | `bswap eax` | v8 |   |
| 0x6A8CD | 0x6A8CD | 0xA006A8CD | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v8 |   |
| 0x6A9F1 | 0x6A9F1 | 0xA006A9F1 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v8 |   |
| 0x8DE03 | 0x8DE03 | 0xA008DE03 | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v8 |   |
| 0xC3453 | 0xC3453 | 0xA00C3453 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v8 |   |
| 0xC3470 | 0xC3470 | 0xA00C3470 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v8 |   |
| 0xC3494 | 0xC3494 | 0xA00C3494 | `0fb111` | `cmpxchg dword ptr [ecx], edx` | v8 |   |
| 0xC34F2 | 0xC34F2 | 0xA00C34F2 | `0fb15904` | `cmpxchg dword ptr [ecx + 4], ebx` | v8 |   |
| 0xC35DB | 0xC35DB | 0xA00C35DB | `0fb15904` | `cmpxchg dword ptr [ecx + 4], ebx` | v8 |   |
| 0xC369F | 0xC369F | 0xA00C369F | `0fb15904` | `cmpxchg dword ptr [ecx + 4], ebx` | v8 |   |
| 0x1032CF | 0x1032CF | 0xA01032CF | `f00fc101` | `lock xadd dword ptr [ecx], eax` | v8 |   |

