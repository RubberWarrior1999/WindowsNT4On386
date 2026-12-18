"""CPU-gated optional-driver folds and guarded WIN32K bit-15 CAS calls.

WIN32K intentionally retains the full-word expected-value comparison under CLI.
It is not an unconditional BTS conversion of the ownership protocol.
"""
from pathlib import Path
import json,shutil,struct,sys
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import kernel_386_v14 as core
import kernel_386_v15 as exchange
from static_386_plan import inspect
from static_386_pe import Image
from static_386_helpers import CPU_EXPORT,MEM_EXPORT
OUT=ROOT/'cas-folds-v22'
CALLS=[0x5db5,0xb466,0xb5a5,0xb69e,0xc76a,0x12bcd,0x15119,0x1fcd5,0x2ee7d,0x9008e,0x99988]
ARITH=0x8d5


def and_loop(image,item,rva,helper,kernel):
    original=bytes.fromhex(item['bytes']);assert len(original)==14
    dest=item['memory']['displacement']-image.base
    asm=f'''pushfd; pushad; call cpu_pc; cpu_pc: pop ebx; sub ebx,cpu_pc;
    {core.cpu_call(helper,False)}; test eax,eax; jz native;
    popad; popfd;
    pushfd; cli; pushad; mov ebp,esp;
    call op_pc; op_pc: pop ebx; sub ebx,op_pc;
    lea edi,[ebx+{dest}];
    mov ecx,[ebp+20]; and ecx,[ebp+28]; mov [ebp+24],ecx;
    pushfd; pop edx; and edx,0x8d5; and dword ptr [ebp+32],0xfffff72a; or [ebp+32],edx;
    lea eax,[ebx+0x3612]; push 4; push eax; push ebp; push edi; {core.memory_call(helper,False)};
    mov eax,[edi]; mov edx,[ebp+20]; mov ecx,eax; and ecx,edx;
    mov [ebp+24],ecx; mov [ebp+28],eax;
    lock and dword ptr [edi],edx;
    cmp eax,eax; pushfd; pop ecx;
    and ecx,0x8d5; and dword ptr [ebp+32],0xfffff72a; or [ebp+32],ecx;
    popad; popfd; jmp done;
    native: popad; popfd;
    .byte {','.join(str(x) for x in original)};
    done:'''
    code=core.assemble(asm,rva)
    instructions=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(code,rva))
    native=next(x.address for x in instructions if x.mnemonic=='lock cmpxchg')
    native_start=native-4
    assert code[native_start-rva:native_start-rva+14]==original
    for old in image.original_relocs:
        if item['rva']<=old<item['rva']+14:image.relocs.add(native_start+old-item['rva'])
    return code,dict(rva=item['rva'],original_cas_rva=0x3612,operation='cmpxchg',
        optimization='whole_loop_lock_and',stub_rva=rva,stub_size=len(code),native_rva=native,
        native_copy_start_rva=native_start,native_copy_size=14,
        compat_atomic_rva=next(x.address for x in instructions if x.mnemonic=='lock and'),asm=asm)


def build_drivers():
    (OUT/'source').mkdir(parents=True,exist_ok=True)
    original_out,original_op=core.OUT,core.operation
    results=[]
    try:
        core.OUT=OUT
        for name in ['ndistapi.sys','halncr.dll']:
            source=next((ROOT/'reports/cas-expanded-v21/candidates').glob('*-'+name))
            data=source.read_bytes();(OUT/'source'/name).write_bytes(data)
            plan,p=inspect(data);assert not plan['failed'] and not plan['rejected']
            plan.update(name=name,guest_path='/WINNT/SYSTEM32/DRIVERS/'+name.upper() if name.endswith('.sys') else None)
            if name=='ndistapi.sys':
                assert len(plan['items'])==6
                for item in plan['items']:
                    assert item['op']=='cmpxchg'
                    item['optimization']='xchg_exchange_loop'
                core.operation=exchange.exchange_operation
            else:
                assert len(plan['items'])==4
                old=next(x for x in plan['items'] if x['rva']==0x3612)
                window=next(x for x in plan['windows'] if old['rva'] in x['items'])
                assert not any(0x360e<x<0x361c for _,x in plan['direct_edges'] if not 0x360e<=_<0x361c)
                raw=p.get_data(0x360e,14);assert raw.hex()=='8bca23c8f00fb10d1cb8018075f2'
                old.update(rva=0x360e,size=14,bytes=raw.hex(),optimization='whole_loop_lock_and',original_cas_rva=0x3612)
                window.update(start=0x360e,end=0x361c,original=raw.hex(),
                    instructions=[dict(rva=0x360e,bytes=raw.hex(),asm='whole guarded retry loop')],items=[0x360e])
                def dispatch(image,item,rva,helper,kernel):
                    if item.get('optimization')=='whole_loop_lock_and':return and_loop(image,item,rva,helper,kernel)
                    return original_op(image,item,rva,helper,kernel)
                core.operation=dispatch
            m=core.build(plan,False);m.update(version='v22',native_486_preserved=True)
            (OUT/(name+'.static.json')).write_text(json.dumps(m,indent=2)+'\n');results.append(m)
    finally:
        core.OUT,core.operation=original_out,original_op
    return results


def bit_asm(rva,helpers,cas_slot):
    return f'''pushfd; pushad; call gate_pc; gate_pc: pop ebx; sub ebx,gate_pc;
    {core.cpu_call(helpers,False)}; test eax,eax; jz native;
    mov eax,[esp+12]; mov eax,[eax+8]; mov ecx,eax; or ecx,0x8000;
    cmp ecx,[esp+20]; jne native;
    mov ecx,[esp+24]; test ecx,3; jnz native;
    popad; popfd;
    pushfd; cli; pushad; mov ebp,esp;
    call commit_pc; commit_pc: pop ebx; sub ebx,commit_pc;
    mov eax,[ebp+12]; mov eax,[eax+8]; mov [ebp+28],eax;
    mov edi,[ebp+24]; mov eax,[ebx+{cas_slot}]; add eax,4;
    push 4; push eax; push ebp; push edi; {core.memory_call(helpers,False)};
    mov eax,[edi]; mov ecx,[ebp+28]; cmp ecx,eax; pushfd; pop esi; jne mismatch;
    lock bts dword ptr [edi],15; jmp result;
    mismatch: mov [edi],eax;
    result: mov [ebp+28],eax;
    and esi,0x8d5; and dword ptr [ebp+32],0xfffff72a; or [ebp+32],esi;
    popad; popfd; ret 4;
    native: popad; popfd; jmp 0x2506;'''


def build_win32k(variant):
    if variant=='up':
        source=ROOT/'kernel-386-v20/win32k.sys';metadata=ROOT/'kernel-386-v20/win32k.sys.static.json'
    else:
        source=ROOT/'reports/iso-v21/mp-modules/win32k.sys';metadata=source.with_name(source.name+'.static.json')
    data=source.read_bytes();m=json.loads(metadata.read_text());assert core.sha(data)==m['output_sha256']
    image=Image(data);p=image.pe
    slot=next(x.address-image.base for d in p.DIRECTORY_ENTRY_IMPORT for x in d.imports if x.name==b'InterlockedCompareExchange')
    rva=image.reserve(0,16);asm=bit_asm(rva,m['helpers'],slot);code=core.assemble(asm,rva);assert image.alloc(code,1)==rva
    for at in CALLS:
        raw=p.get_data(at,5)
        assert raw[0]==0xe8 and at+5+int.from_bytes(raw[1:],'little',signed=True)==0x2506
        assert not any(at<=x<at+5 for x in image.original_relocs)
        image.data[at:at+5]=core.relative(0xe8,at,rva)
    output=image.finish();target=OUT/('win32k-'+variant+'.sys');target.write_bytes(output)
    q=pefile.PE(data=output);ins=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(code,rva))
    for old in m['operations']:
        assert q.get_data(old['stub_rva'],old['stub_size'])==p.get_data(old['stub_rva'],old['stub_size'])
    oldimports={(d.dll.lower(),s.name,s.ordinal if s.import_by_ordinal else None,s.address) for d in p.DIRECTORY_ENTRY_IMPORT for s in d.imports}
    newimports={(d.dll.lower(),s.name,s.ordinal if s.import_by_ordinal else None,s.address) for d in q.DIRECTORY_ENTRY_IMPORT for s in d.imports}
    assert oldimports==newimports
    oldexports={(s.name,s.address,s.ordinal) for s in p.DIRECTORY_ENTRY_EXPORT.symbols}
    assert oldexports=={(s.name,s.address,s.ordinal) for s in q.DIRECTORY_ENTRY_EXPORT.symbols}
    result=dict(variant=variant,source_sha256=core.sha(data),output_sha256=core.sha(output),
        source=str(source),output=str(target),stub_rva=rva,stub_size=len(code),asm=asm,
        bts_rva=next(x.address for x in ins if x.mnemonic=='lock bts'),
        mismatch_store_rva=next(x.address for x in ins if x.mnemonic=='mov' and x.op_str=='dword ptr [edi], eax'),
        native_tail_rva=next(x.address for x in ins if x.mnemonic=='jmp' and x.op_str=='0x2506'),
        cas_iat_rva=slot,helpers=m['helpers'],call_sites=CALLS,
        fault_pc='Original bound NTOSKRNL InterlockedCompareExchange entry + 4',
        retains_full_word_comparison_under_cli=True,aligned_single_page_only=True,
        unexpected_shape_uses_original_callee=True,native_486_uses_original_callee=True,
        imports_exports_and_prior_stubs_unchanged=True,
        limits='One admitted 386, ordinary RAM below 32 MiB, no NMI/DMA writers. Other CPUs and unexpected operands use the original callee.')
    (OUT/('win32k-'+variant+'.json')).write_text(json.dumps(result,indent=2)+'\n')
    return result


def main():
    drivers=build_drivers();graphics=[build_win32k(v) for v in ['up','mp']]
    result=dict(version='v22',driver_files=[dict(name=m['name'],sha256=m['output_sha256'],
        operations=len(m['operations']),optimizations=[x.get('optimization') for x in m['operations']]) for m in drivers],
        win32k_variants=graphics,new_direct_folds=7,new_generic_driver_fallbacks=3,
        guarded_bts_unique_call_sites=11,native_486_plus_preserved=True,installed=False)
    (OUT/'build.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({k:v for k,v in result.items() if k!='win32k_variants'},indent=2),flush=True)


if __name__=='__main__':main()
