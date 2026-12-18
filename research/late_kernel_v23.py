"""Activate kernel dispatch changes after the first successful write preflight.

The original memory helper has already exercised NT's recursive page-table
mapping before this normal-return hook runs. Interrupts stay off while checking
all destination mappings and changing bytes. Missing pages defer activation.
The hook restores its own original epilogue; no steady-state check is added.
"""
from arithmetic_v23 import *
from static_386_pe import Image
from static_386_helpers import MEM_EXPORT
from arithmetic_lite_v23 import decode_lite


def table(image,rows):
    pages=collections.defaultdict(list)
    for r in rows:pages[r['rva']&~4095].append(r)
    start=image.reserve(sum(12+24*len(v) for v in pages.values()),4);cursor=start
    for n,(page,rs) in enumerate(sorted(pages.items())):
        end=cursor+12+24*len(rs);struct.pack_into('<III',image.data,cursor,page,len(rs),end if n<len(pages)-1 else 0);cursor+=12
        for r in rs:
            old,new=bytes.fromhex(r['original']),bytes.fromhex(r['replacement']);assert len(old)==len(new)<=8
            assert r['rva']//4096==(r['end_rva']-1)//4096
            struct.pack_into('<II8s8s',image.data,cursor,r['rva'],len(new),new,old)
            for fix in r.get('new_relocations',[]):image.relocs.add(cursor+8+fix)
            cursor+=24
    return start,len(pages)


def build(key,rows):
    source=(OUT/'source'/key).read_bytes();image=Image(source);p=image.pe
    exports={s.name.decode():s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name};helper=exports[MEM_EXPORT]
    md=Cs(CS_ARCH_X86,CS_MODE_32);ins=list(md.disasm(p.get_data(helper,0x600),helper));end=next(n for n,i in enumerate(ins) if i.mnemonic=='ret' and i.op_str=='0x10')
    epilogue=ins[end-5:end];assert [i.mnemonic for i in epilogue]==['pop','pop','pop','mov','pop']
    assert [i.op_str for i in epilogue]==['edi','esi','ebx','esp, ebp','ebp']
    hook=epilogue[0].address;raw=p.get_data(hook,5);cleanup=p.get_data(hook,6);assert cleanup==bytes.fromhex('5f5e5b89ec5d')
    _,_,protected,_=decode_lite(source);assert not any(hook<x<hook+6 for x in protected)
    assert not any(hook<=r<hook+6 for r in image.relocs)
    late_state=image.reserve(64,16)
    restore=dict(module=key,rva=hook,end_rva=hook+5,bytes=5,original=raw.hex(),replacement=raw.hex(),kind='LATE_HOOK_RESTORE',new_relocations=[])
    late_rows=list(rows)+[restore];tab,pages=table(image,late_rows);entry=image.reserve(0,16)
    asm='''.byte 95,94,91,137,236,93;
    pushfd; pushad; call lp; lp: pop ebx; sub ebx,lp; cli;
    '''+f'''cmp byte ptr fs:[0x138],3; jne finished;
    cmp byte ptr [ebx+{exports['KeNumberProcessors']}],1; ja finished;
    lea esi,[ebx+{tab}];
    check_page: mov eax,[esi]; add eax,ebx; mov edx,eax; shr edx,22;
    mov edx,[edx*4+0xc0300000]; test edx,1; jz finished; test edx,0x80; jnz finished;
    shr eax,10; and eax,0x3ffffc; mov edx,[eax+0xc0000000]; test edx,1; jz finished;
    test edx,4; jnz finished; and edx,0xfffff000; cmp edx,0x2000000; jae finished;
    cmp edx,0xa0000; jb checked; cmp edx,0x100000; jb finished;
    checked: mov esi,[esi+8]; test esi,esi; jz ready; add esi,ebx; jmp check_page;
    ready: cld; lea ebp,[ebx+{late_state}]; lea esi,[ebx+{tab}];
    page_loop: mov ecx,[esi+4]; lea edi,[esi+12];
    patch_loop: push ecx; push esi; mov edx,edi; lea esi,[edi+8]; mov ecx,[edi+4]; mov edi,[edi]; add edi,ebx;
    rep movsb; mov edi,edx; pop esi; pop ecx; add edi,24; inc dword ptr [ebp+8]; loop patch_loop;
    mov esi,[esi+8]; test esi,esi; jz activated; add esi,ebx; jmp page_loop;
    activated: mov dword ptr [ebp],1;
    finished: popad; popfd; ret 16;'''
    code=core.assemble(asm,entry);assert image.alloc(code,1)==entry
    output=image.finish();early=dict(module=key,rva=hook,end_rva=hook+5,bytes=5,original=raw.hex(),replacement=core.relative(0xe9,hook,entry).hex(),kind='LATE_KERNEL_INIT_HOOK',new_relocations=[])
    meta=dict(state_rva=late_state,table_rva=tab,entry_rva=entry,entry_size=len(code),hook_rva=hook,original_epilogue=cleanup.hex(),rows=late_rows,sites=len(late_rows),pages=pages,
        activation='Normal return of first successful I386StaticPrepareWrite with all destination code pages already resident supervisor RAM. PTE-only checks under CLI, then restore original epilogue.',
        native_486_hook_installed=False,steady_state_checks_added=0)
    return output,early,meta
