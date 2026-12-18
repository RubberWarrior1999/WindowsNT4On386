"""Offscreen NT4 Unicode functional checks; identical worker for control/new VMs."""
from arithmetic_guest_v24 import *
from static_386_pe import Image
DEST=ROOT/'boolean-v25';ULAB=DEST/'lab'
APIS=['RtlUpcaseUnicodeChar','RtlUnicodeToMultiByteN','RtlUpcaseUnicodeToMultiByteN','RtlUnicodeToOemN','RtlUpcaseUnicodeToOemN','RtlCompareUnicodeString','NtQueryPerformanceCounter']

def build():
    ULAB.mkdir(exist_ok=True);source=(ROOT/'optimization-v24/lab/winlogon.exe').read_bytes();im=Image(source,nonpaged=False);p=im.pe;oldentry=p.OPTIONAL_HEADER.AddressOfEntryPoint
    imports={s.name.decode():s.address-im.base for imp in p.DIRECTORY_ENTRY_IMPORT for s in imp.imports if s.name};state=im.reserve(0x9000,4096);names={n:im.alloc(n.encode()+b'\0',1) for n in APIS+['NTDLL.DLL']};greek=im.alloc(('a\u00e4b\u03c0z\u00e9\u00df\u0436'*32).encode('utf-16-le'),2);entry=im.reserve(0,16)
    text=('a\u00e4b\u00e9z\u00f1\u00df\u00fc'*32).encode('utf-16-le');assert len(text)==512;im.data[state+0x1000:state+0x1200]=text
    code=f'''pushfd;pushad;call ue;ue:pop ebx;sub ebx,ue;lea esi,[ebx+{state}];
    lea eax,[esi+16];push eax;push 0;push 0;lea eax,[ebx+thread];push eax;push 0;push 0;call dword ptr [ebx+{imports['CreateThread']}];
    test eax,eax;jz entryfail;push eax;call dword ptr [ebx+{imports['CloseHandle']}];jmp resume;
    entryfail:mov dword ptr [esi],0x25b0bad1;
    resume:popad;popfd;jmp {oldentry};
    thread:push ebx;push esi;push edi;push ebp;call tp;tp:pop ebx;sub ebx,tp;lea esi,[ebx+{state}];
    push 60000;call dword ptr [ebx+{imports['Sleep']}];mov dword ptr [esi],0x25b00001;
    lea eax,[ebx+{names['NTDLL.DLL']}];push eax;call dword ptr [ebx+{imports['GetModuleHandleA']}];test eax,eax;jz bad;mov ebp,eax;'''
    for n,name in enumerate(APIS):code+=f'''lea eax,[ebx+{names[name]}];push eax;push ebp;call dword ptr [ebx+{imports['GetProcAddress']}];test eax,eax;jz bad;mov [esi+{0x100+n*4}],eax;'''
    code+='''lea eax,[esi+0x3000];mov [esi+0x2c],eax;mov dword ptr [esi+0x30],0;mov dword ptr [esi+0x34],0;
    xor edi,edi;upperloop:movzx eax,word ptr [esi+edi*2+0x1000];push eax;call dword ptr [esi+0x100];mov [esi+edi*2+0x1400],ax;inc edi;cmp edi,256;jb upperloop;
    lea eax,[esi+0x1000];mov [esi+0x44],eax;lea eax,[esi+0x1400];mov [esi+0x4c],eax;
    mov dword ptr [esi+0x20],0;
    lengthloop:mov eax,[esi+0x20];shl eax,1;or eax,0x02000000;mov [esi+0x40],eax;mov [esi+0x48],eax;
    mov dword ptr [esi+0x24],0;
    familyloop:mov edi,[esi+0x24];lea edi,[esi+edi*8+0x104];
    mov eax,[esi+0x20];shl eax,1;push eax;lea eax,[esi+0x1400];push eax;lea eax,[esi+0x80];push eax;push 512;lea eax,[esi+0x1c00];push eax;call dword ptr [edi];
    test eax,eax;jnz bad;mov eax,[esi+0x20];shl eax,1;push eax;lea eax,[esi+0x1000];push eax;lea eax,[esi+0x84];push eax;push 512;lea eax,[esi+0x1800];push eax;call dword ptr [edi+4];test eax,eax;jnz bad;
    cmp dword ptr [esi+0x34],0;jne record_output;
    mov ecx,[esi+0x80];cmp ecx,[esi+0x84];jne mismatch;push esi;push edi;lea edi,[esi+0x1800];lea esi,[esi+0x1c00];cld;repe cmpsb;pop edi;pop esi;jne mismatch;
    record_output:push edi;mov edi,[esi+0x2c];mov eax,[esi+0x34];mov [edi],eax;mov eax,[esi+0x20];mov [edi+4],eax;mov eax,[esi+0x24];mov [edi+8],eax;mov dword ptr [edi+12],0;mov ecx,[esi+0x84];mov [edi+16],ecx;lea eax,[ecx+20];add [esi+0x30],eax;add [esi+0x2c],eax;add edi,20;push esi;lea esi,[esi+0x1800];cld;rep movsb;pop esi;pop edi;
    inc dword ptr [esi+8];inc dword ptr [esi+0x24];cmp dword ptr [esi+0x24],2;jb familyloop;
    push 1;lea eax,[esi+0x48];push eax;lea eax,[esi+0x40];push eax;call dword ptr [esi+0x114];test eax,eax;jnz mismatch;inc dword ptr [esi+8];
    inc dword ptr [esi+0x20];cmp dword ptr [esi+0x20],65;jb lengthloop;
    cmp dword ptr [esi+0x34],0;jne start_timing;mov dword ptr [esi+0x34],1;push esi;push edi;lea edi,[esi+0x1000];'''
    code+=f'''lea esi,[ebx+{greek}];mov ecx,512;cld;rep movsb;pop edi;pop esi;xor edi,edi;jmp upperloop;'''
    code+='''start_timing:mov dword ptr [esi+0x24],0;timing_family:mov dword ptr [esi+0x28],0;
    timing_block:lea eax,[esi+0x90];push eax;lea eax,[esi+0xa0];push eax;call dword ptr [esi+0x118];test eax,eax;jnz bad;
    mov ebp,128;mov edi,[esi+0x24];lea edi,[esi+edi*8+0x108];
    timed_call:push 512;lea eax,[esi+0x1000];push eax;lea eax,[esi+0x84];push eax;push 512;lea eax,[esi+0x1800];push eax;call dword ptr [edi];test eax,eax;jnz bad;dec ebp;jnz timed_call;
    push 0;lea eax,[esi+0xa8];push eax;call dword ptr [esi+0x118];test eax,eax;jnz bad;
    mov eax,[esi+0xa8];mov edx,[esi+0xac];sub eax,[esi+0xa0];sbb edx,[esi+0xa4];mov ecx,[esi+0x24];shl ecx,3;add ecx,[esi+0x28];mov [esi+ecx*8+0x200],eax;mov [esi+ecx*8+0x204],edx;
    inc dword ptr [esi+0x28];cmp dword ptr [esi+0x28],8;jb timing_block;inc dword ptr [esi+0x24];cmp dword ptr [esi+0x24],2;jb timing_family;
    mov dword ptr [esi],0x25b0d00d;jmp done;
    mismatch:mov eax,0x25bad002;
    bad:mov [esi+4],eax;mov dword ptr [esi],0x25b0bad0;
    done:pop ebp;pop edi;pop esi;pop ebx;xor eax,eax;ret 4;'''
    data=core.assemble(code,entry);im.alloc(data,1);struct.pack_into('<I',im.data,p.OPTIONAL_HEADER.get_field_absolute_offset('AddressOfEntryPoint'),entry);out=im.finish();(ULAB/'winlogon.exe').write_bytes(out)
    (ULAB/'unicode-worker.json').write_text(json.dumps(dict(state_rva=state,entry_rva=entry,original_entry=oldentry,source_sha256=core.sha(source),sha256=core.sha(out),APIs=APIS,asm=code,functional_cases=390,all_residue_lengths_0_through_64=True,non_ASCII_input=True,additional_timing_blocks=16,scope='Latin representable characters: independent char-wise uppercase/conversion check. Greek/Cyrillic best-fit: record complete exact output history for differential control comparison; no assumption that uppercase commutes with best-fit conversion. Both phases check case-insensitive Unicode equality. No invalid pointers submitted to WINLOGON.'),indent=2)+'\n');print('Unicode worker built',len(out),flush=True)

def summary(data):
    result=globals()['gdi_summary'](data)
    if not result.get('kernel_present'):return result
    c=PresentCapture.__new__(PresentCapture);c.data=data;c.base=int(result['kernel_base'],16);m=json.loads((ULAB/'unicode-worker.json').read_text())
    try:
        for process in result.get('processes',[]):
            if process['name'].lower()!='winlogon.exe':continue
            ep=int(process['eprocess'],16);cr3=c.val(ep+0x18);base=c.val(c.val(ep+0x18c)+8,cr3);at=base+m['state_rva'];marker=c.val(at,cr3);result.update(unicode_marker=hex(marker),unicode_error=hex(c.val(at+4,cr3)),unicode_cases=c.val(at+8,cr3))
            if marker==0x25b0d00d:
                size=c.val(at+0x30,cr3);assert size<=0x6000;history=c.read(at+0x3000,size,cr3)
                result.update(unicode_QPC_frequency=struct.unpack('<Q',c.read(at+0x90,8,cr3))[0],unicode_QPC_ticks=list(struct.unpack('<16Q',c.read(at+0x200,128,cr3))),unicode_output_history_hex=history.hex(),unicode_output_history_sha256=core.sha(history))
    except (ValueError,KeyError,struct.error) as e:result['unicode_analysis_error']=str(e)
    return result

def boot(kind,label,seconds):
    vm=ROOT/'vm'/('arith-v23-'+kind)
    if kind.endswith('486'):
        import headless_boot_v14 as h
        folder=ROOT/'reports'/label;assert not folder.exists();folder.mkdir();h.VM=vm;h.summary=summary;h.qemu(folder,int(seconds),'disk-cas-lab.img')
    else:
        import boot_86box_private_v14 as h
        sys.argv=[sys.argv[0],label,seconds];h.main(vm_dir=vm,summary_fn=summary,post_logon_seconds=int(seconds),first_capture_seconds=60,stop_when=lambda r:r.get('worker_marker')=='0x23a0d00d' and r.get('unicode_marker') in ['0x25b0d00d','0x25b0bad0','0x25b0bad1'])

from arithmetic_guest_v24 import summary as gdi_summary
if __name__=='__main__':
    if len(sys.argv)==1:build()
    else:boot(*sys.argv[1:])
