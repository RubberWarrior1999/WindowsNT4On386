"""Read-only video review plus a separate, tested register-BSWAP prototype.

The prototype is deliberately not added to the v22 CAS ISO.
"""
from cas_folds_v22 import ROOT,core,pefile,Cs,CS_ARCH_X86,CS_MODE_32
from pathlib import Path
import json,shutil,struct
import test_static_386_v14 as test
from test_cpu_family_v13 import PROFILES
OUT=ROOT/'reports/video-study-v22'


def main():
    data=(ROOT/'kernel-386-v20/vga.dll').read_bytes();p=pefile.PE(data=data)
    meta=json.loads((ROOT/'kernel-386-v20/vga.dll.static.json').read_text());output=bytearray(data);patches=[]
    for op in meta['operations']:
        ins=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(p.get_data(op['stub_rva'],op['stub_size']),op['stub_rva']))
        starts=[x.address for x in ins if x.mnemonic=='pushfd'];assert len(starts)==2
        start=starts[1];end=next(x.address for x in ins if x.mnemonic=='jmp' and x.address<op['native_rva'])
        item=next(x for x in meta['items'] if x['rva']==op['rva']);reg=item['dest_register'];assert reg in ['eax','edx']
        low,high=('al','ah') if reg=='eax' else ('dl','dh')
        asm=f'pushfd; xchg {low},{high}; ror {reg},16; xchg {low},{high}; popfd; jmp {op["stub_rva"]+op["stub_size"]};'
        code=core.assemble(asm,start);assert len(code)<=end-start
        assert not any(start<=e.rva<end for b in p.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type)
        offset=p.get_offset_from_rva(start);output[offset:offset+end-start]=code+bytes([0x90])*(end-start-len(code))
        old_count=sum(start<=x.address<=end for x in ins)
        new_count=len(list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(code,start)))
        patches.append(dict(original_bswap_rva=hex(op['rva']),compatible_body_rva=hex(start),
            bytes_available=end-start,new_bytes=len(code),old_executed_instructions=old_count,
            new_executed_instructions=new_count,removed_cli=True,native_branch_unchanged=True))
    q=pefile.PE(data=bytes(output));struct.pack_into('<I',output,q.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),q.generate_checksum())
    payload=bytes(output);target=OUT/'vga-register-swap-prototype.dll';target.write_bytes(payload)
    q=pefile.PE(data=payload);assert q.OPTIONAL_HEADER.CheckSum==q.generate_checksum()
    for op in meta['operations']:
        native=op['native_rva'];assert q.get_data(native-2,op['stub_rva']+op['stub_size']-native+2)==p.get_data(native-2,op['stub_rva']+op['stub_size']-native+2)
    folder=OUT/'fixture';(folder/'source').mkdir(parents=True,exist_ok=True)
    for name in ['ntoskrnl.exe','ntoskrnl.exe.static.json','win32k.sys','win32k.sys.static.json']:
        shutil.copyfile(ROOT/'kernel-386-v20'/name,folder/name)
    shutil.copyfile(ROOT/'kernel-386-v14/source/win32k.sys',folder/'source/win32k.sys')
    shutil.copyfile(ROOT/'kernel-386-v14/source/vga.dll',folder/'source/vga.dll')
    (folder/'vga.dll').write_bytes(payload);meta['output_sha256']=core.sha(payload)
    (folder/'vga.dll.static.json').write_text(json.dumps(meta));test.OUT=folder;cases=0
    for base in [0,1]:
        for profile in PROFILES:
            f=test.Fixture('vga.dll',profile,base)
            ops={x['rva']:x for x in meta['operations']}
            for item in meta['items']:
                for seed in range(8):f.trial(item,ops[item['rva']],seed);cases+=1
    report=dict(passed=True,prototype_only=True,included_in_v22_iso=False,source_sha256=core.sha(data),
        prototype_sha256=core.sha(payload),cases=cases,cpu_profiles=13,two_load_bases=True,
        sites=13,registers_and_flags_preserved=True,native_486_dispatch_and_bswap_bytes_unchanged=True,
        patches=patches,measured_speedup=None,
        vga_sys='No decoded BSWAP/XADD/CMPXCHG and no Interlocked imports; most opportunities involve hardware-specific mode/port operations.',
        videoprt_sys='No decoded BSWAP/XADD/CMPXCHG. CompareMemory, MoveMemory and ZeroMemory are export forwarders to NTOSKRNL, not local copy loops.',
        next_candidate='Move CPU selection outside complete VGA conversion loops after proving every direct/indirect entry. Current per-site selectors remain unchanged.',
        limits='Prototype has final-code CPU/register/flag tests; no full graphics workload boot has been run with this separate VGA prototype. Port/MMIO widths and order are not changed.')
    (OUT/'review.json').write_text(json.dumps(report,indent=2)+'\n')
    for language in ['ES','EN']:
        if language=='ES':
            text=f'''Revisión de VGA.SYS, VIDEOPRT.SYS y VGA.DLL\n\nVGA.SYS: no encontré BSWAP/XADD/CMPXCHG ni importaciones Interlocked.\nVIDEOPRT.SYS: tampoco hay nuevas atómicas que sustituir. VideoPortCompareMemory,\nVideoPortMoveMemory y VideoPortZeroMemory reenvían al kernel; sus RVA de exportación\napuntan a cadenas de reenvío, no a código de copia local.\n\nVGA.DLL: preparé un prototipo separado para sus 13 reemplazos de BSWAP. Conserva\nel selector de CPU y los bytes nativos del 486. La operación del 386 trabaja\ndirectamente sobre EAX/EDX, con PUSHFD/XCHG/ROR/XCHG/POPFD, sin el segundo PUSHAD\nni CLI ni otra llamada PIC. Conserva todos los registros ajenos y EFLAGS.\nLos bloques pasan de 15 a 6 instrucciones ejecutadas, incluido su salto final;\nel selector común de CPU permanece igual. Esto no es una medida de tiempo.\nPasaron {cases} casos, 13 perfiles de CPU y dos bases de carga.\n\nNo está en la ISO v22: es un prototipo de análisis independiente y aún no se ha\nprobado en un arranque con una carga gráfica real. La siguiente oportunidad\nes elegir CPU una vez por bucle de conversión (p. ej. alrededor de 0x8F14/0x8F58),\npero hay entradas indirectas que deben demostrarse. Se conserva la anchura y el\norden de accesos a puertos, latches y memoria de vídeo.\n'''
        else:
            text=f'''Video module review\n\nVGA.SYS and VIDEOPRT.SYS have no decoded BSWAP/XADD/CMPXCHG or new Interlocked calls.\nVIDEOPRT's CompareMemory/MoveMemory/ZeroMemory exports forward to NTOSKRNL; their\nexport RVAs refer to forwarder strings, not local memory-copy implementations.\n\nA separate VGA.DLL prototype simplifies its 13 register-BSWAP fallbacks while\nretaining the existing CPU dispatch and native >=486 instruction bytes. The\n386 body uses PUSHFD/XCHG/ROR/XCHG/POPFD plus its final jump: six instructions\ninstead of fifteen, with the second PUSHAD/POPAD, CLI and PIC call removed.\nAll other registers and EFLAGS are preserved. {cases} final-code cases passed\nacross thirteen CPU profiles and two load bases. No elapsed-time speedup is claimed.\n\nThis prototype is not in the v22 ISO and has not had a real graphics-workload boot.\nDispatching once per conversion loop is the next candidate, but indirect entries\nmust be proved. Hardware port/MMIO access widths, latch operations and order remain\nunchanged.\n'''
        (OUT/('README-'+language+'.txt')).write_text(text,encoding='utf-8')
    print(json.dumps({k:v for k,v in report.items() if k!='patches'},indent=2),flush=True)


if __name__=='__main__':main()
