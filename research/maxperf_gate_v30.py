"""One initialization-time 386 selector; native arithmetic stays on disk.

386-only patch records change the exact original instruction lengths in memory.
There are no branches, NOP padding or CPU checks at arithmetic sites. User image
pages are made executable/write-copy and restored, through this build's actual
NTDLL syscall IDs. NTDLL gates LdrInitializeThunk, other modules gate PE entry.
"""
from arithmetic_v23 import *
from static_386_pe import Image
USER={'gdi32.dll','user32.dll','ntdll.dll','msvcrt.dll'}
PROFILE='386'

def transform(asm,key,ids):
    # Publish initialized state only after the single owner has restored
    # protection and flushed. New threads cannot race a live page-protect cycle.
    needle='cmp dword ptr [ebp],0; jne finished;'
    assert asm.count(needle)==1
    asm=asm.replace(needle,needle+'''lock_retry:mov eax,1;xchg eax,[ebp+32];test eax,eax;jnz lock_retry;
    cmp dword ptr [ebp],0;jne release_lock;''')
    if PROFILE=='486':
        begin=asm.index('pushfd; pop edx;');end=asm.index('compatible:',begin)
        selector='''pushfd;pop edx;mov ecx,edx;xor ecx,0x40000;push ecx;popfd;
        pushfd;pop ecx;xor ecx,edx;and ecx,0x40000;push edx;popfd;test ecx,ecx;jz native;
        pushfd;pop edx;mov ecx,edx;xor ecx,0x200000;push ecx;popfd;
        pushfd;pop ecx;xor ecx,edx;and ecx,0x200000;push edx;popfd;test ecx,ecx;jz compatible;
        push ebx;xor eax,eax;cpuid;cmp eax,1;jb cpuid_unknown;
        mov eax,1;cpuid;and eax,0xf00;cmp eax,0x400;pop ebx;jne native;jmp compatible;
        cpuid_unknown:pop ebx;jmp native;
        '''
        asm=asm[:begin]+selector+asm[end:]
    if key not in USER and PROFILE=='486':
        assert 'cld; lea esi,' in asm
        asm=asm.replace('cld; lea esi,','pushfd;cli;mov eax,cr0;mov [ebp+36],eax;and eax,0xfffeffff;mov cr0,eax;cld; lea esi,',1)
        asm=asm.replace('patched: mov dword ptr [ebp],1;','patched:mov eax,[ebp+36];mov cr0,eax;popfd;mov dword ptr [ebp],1;',1)
    if key in USER:
        assert 'patched: mov dword ptr [ebp],1;' in asm
        asm=asm.replace('patched: mov dword ptr [ebp],1;','patched:')
        asm=asm.replace('push 0; push 0; push -1; call flush;','push 0; push 0; push -1; call flush;mov dword ptr [ebp],1;')
        needle='restore_failed: mov eax,[esi]; mov [ebp+12],eax;'
        assert needle in asm
        asm=asm.replace(needle,needle+'''push 0xc0000045;push -1;call terminate;fail_closed:jmp fail_closed;''')
        asm+=f'''terminate:mov eax,{ids['NtTerminateProcess']};lea edx,[esp+4];int 0x2e;ret 8;'''
    asm=asm.replace('jmp finished; native: mov dword ptr [ebp],2;','jmp release_lock; native: mov dword ptr [ebp],2;')
    needle='finished: popad; popfd;'
    assert needle in asm
    asm=asm.replace(needle,'release_lock:xor eax,eax;xchg eax,[ebp+32];'+needle)
    return asm



def build(key,rows,source_override=None,extra_admission=''):
    source=source_override if source_override is not None else (OUT/'source'/key).read_bytes();image=Image(source,nonpaged=key not in USER);p=image.pe
    if not rows:return source,dict(module=key,sites=0,source_sha256=core.sha(source),output_sha256=core.sha(source))
    nt=pefile.PE(str(OUT/'source/ntdll.dll'));ex={s.name.decode():s.address for s in nt.DIRECTORY_ENTRY_EXPORT.symbols if s.name};ids={}
    for name in ['NtProtectVirtualMemory','NtFlushInstructionCache','NtTerminateProcess']:
        code=nt.get_data(ex[name],5);assert code[0]==0xb8;ids[name]=int.from_bytes(code[1:],'little')
    state=image.reserve(64,16);pages=collections.defaultdict(list)
    for row in rows:
        assert row['rva']//4096==(row['end_rva']-1)//4096
        pages[row['rva']&~4095].append(row)
    table=image.reserve(sum(12+24*len(v) for v in pages.values()),4);cursor=table
    for n,(page,rs) in enumerate(sorted(pages.items())):
        end=cursor+12+24*len(rs);nxt=end if n<len(pages)-1 else 0
        struct.pack_into('<III',image.data,cursor,page,len(rs),nxt);cursor+=12
        for r in rs:
            old,new=bytes.fromhex(r['original']),bytes.fromhex(r['replacement']);assert len(old)==len(new)<=8
            struct.pack_into('<II8s8s',image.data,cursor,r['rva'],len(old),new,old)
            for fix in r.get('new_relocations',[]):
                assert 0<=fix and fix+4<=len(new);image.relocs.add(cursor+8+fix)
            cursor+=24
    original_entry=p.OPTIONAL_HEADER.AddressOfEntryPoint;entry=image.reserve(0,16);hook=None
    if key=='ntdll.dll':
        at=ex['LdrInitializeThunk'];old=p.get_data(at,8);assert old==bytes.fromhex('8d44241089442404')
        assert not any(at<=r<at+8 for r in image.relocs)
        image.data[at:at+8]=core.relative(0xe9,at,entry)+b'\xcc'*3;hook=dict(rva=at,original=old.hex())
        tail='.byte '+','.join(str(x) for x in old)+f'; jmp {at+8};'
    elif original_entry:tail=f'jmp {original_entry};'
    else:
        assert key=='gdi32.dll';tail='mov eax,1; ret 12;'
    asm=f'''pushfd; pushad; call anchor; anchor: pop ebx; sub ebx,anchor;
    lea ebp,[ebx+{state}]; cmp dword ptr [ebp],0; jne finished;
    pushfd; pop edx; mov ecx,edx; xor ecx,0x40000; push ecx; popfd;
    pushfd; pop ecx; xor ecx,edx; and ecx,0x40000; push edx; popfd;
    test ecx,ecx; jnz native;
    pushfd; pop edx; mov ecx,edx; xor ecx,0x200000; push ecx; popfd;
    pushfd; pop ecx; xor ecx,edx; and ecx,0x200000; push edx; popfd;
    test ecx,ecx; jz compatible;
    push ebx; xor eax,eax; cpuid; cmp eax,1; jb cpuid_unknown;
    mov eax,1; cpuid; and eax,0xf00; cmp eax,0x300; pop ebx; jne native; jmp compatible;
    cpuid_unknown: pop ebx; jmp native;
    compatible:
    {extra_admission}
    cld; lea esi,[ebx+{table}];
    page_loop: ;'''
    if key in USER:
        asm+='''mov eax,[esi]; add eax,ebx; mov [ebp+16],eax; mov dword ptr [ebp+20],4096;
        lea eax,[ebp+24]; push eax; push 0x80; lea eax,[ebp+20]; push eax; lea eax,[ebp+16]; push eax; push -1; call protect;
        mov [ebp+4],eax; test eax,eax; js protect_failed;'''
    asm+='''mov ecx,[esi+4]; lea edi,[esi+12];
    patch_loop: push ecx; push esi; mov edx,edi; lea esi,[edi+8]; mov ecx,[edi+4]; mov edi,[edi]; add edi,ebx;
    rep movsb; mov edi,edx; pop esi; pop ecx; add edi,24; inc dword ptr [ebp+8]; loop patch_loop;'''
    if key in USER:
        asm+='''lea eax,[ebp+28]; push eax; push dword ptr [ebp+24]; lea eax,[ebp+20]; push eax; lea eax,[ebp+16]; push eax; push -1; call protect;
        mov [ebp+4],eax; test eax,eax; js restore_failed; jmp next_page;
        protect_failed: mov eax,[esi]; mov [ebp+12],eax; jmp next_page;
        restore_failed: mov eax,[esi]; mov [ebp+12],eax;'''
    asm+='''next_page: mov esi,[esi+8]; test esi,esi; jz patched; add esi,ebx; jmp page_loop;
    patched: mov dword ptr [ebp],1;'''
    if key in USER:asm+='''push 0; push 0; push -1; call flush;'''
    asm+='''jmp finished; native: mov dword ptr [ebp],2;
    finished: popad; popfd;'''+tail
    if key in USER:
        asm+=f'''protect: mov eax,{ids['NtProtectVirtualMemory']}; lea edx,[esp+4]; int 0x2e; ret 20;
        flush: mov eax,{ids['NtFlushInstructionCache']}; lea edx,[esp+4]; int 0x2e; ret 12;'''
    asm=transform(asm,key,ids);code=core.assemble(asm,entry);assert image.alloc(code,1)==entry
    if key!='ntdll.dll':struct.pack_into('<I',image.data,p.OPTIONAL_HEADER.get_field_absolute_offset('AddressOfEntryPoint'),entry)
    result=image.finish();q=pefile.PE(data=result)
    # On-disk arithmetic must be byte-identical to v22, including every native IMUL.
    for r in rows:assert q.get_data(r['rva'],r['bytes'])==bytes.fromhex(r['original'])
    assert q.verify_checksum()
    meta=dict(module=key,sites=len(rows),pages=len(pages),source_sha256=core.sha(source),output_sha256=core.sha(result),
              entry_rva=entry,original_entry_rva=original_entry,state_rva=state,table_rva=table,stub_size=len(code),hook=hook,
              user_image=key in USER,syscall_ids=ids if key in USER else {},asm=asm,arithmetic_original_on_disk=True,
              cpu_selection='AC toggle rejects 486+; ID toggle and CPUID leaf 1 reject non-386 CPUs with fixed AC. Unsupported/unknown CPUID stays native. One initialization check, original registers/EFLAGS restored.',
              limits='Single-CPU 386 initialization before module services become callable. NTDLL initializes at first LdrInitializeThunk; subsequent thread starts use cached state. User patch failures retain affected original legal-386 instructions. No live hot-patching of an already running installation.')
    return result,meta


def main():
    rows=json.loads((OUT/'safe-sites.json').read_text());folder=OUT/'gated';folder.mkdir(exist_ok=True)
    for key in {r['key'] for r in json.loads((OUT/'sources.json').read_text())['modules']}:
        data,meta=build(key,[r for r in rows if r['module']==key]);(folder/key).write_bytes(data);(folder/(key+'.json')).write_text(json.dumps(meta,indent=2)+'\n');print(key,meta['sites'],len(data),flush=True)


if __name__=='__main__':main()
