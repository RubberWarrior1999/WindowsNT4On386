"""Read final captured RAM: 386 replacements and 486 original arithmetic."""
from arithmetic_v23 import *
from verify_runtime_v17 import PresentCapture

def present_read(c,address,size,cr3):
    # Kernel prototype/transition PTEs are not hardware mappings. Never read a
    # bogus PFN from a software PTE to claim original or patched instruction bytes.
    for a in range(address&~4095,((address+size+4095)&~4095),4096):
        pd=struct.unpack_from('<I',c.data,cr3+(a>>22)*4)[0]
        if not pd&1:raise ValueError('PDE not present')
        if not pd&0x80:
            pt=struct.unpack_from('<I',c.data,(pd&~4095)+((a>>12)&1023)*4)[0]
            if not pt&1:raise ValueError('PTE not hardware-present')
    return c.read(address,size,cr3)


def verify(label,native):
    c=PresentCapture(label,ROOT/'cas-fast-v20');result=c.summary;assert result['bugcheck'][0]=='0x0' and result['worker_marker']=='0x23a0d00d'
    allrows=json.loads((OUT/'safe-sites.json').read_text());modules={x['name'].lower():(int(x['base'],16),0x30000) for x in c.modules()}
    ep=int(next(x for x in result['processes'] if x['name'].lower()=='winlogon.exe')['eprocess'],16);cr3=c.val(ep+0x18);peb=c.val(ep+0x18c);ldr=c.val(peb+0xc,cr3);head=ldr+0xc;node=c.val(head,cr3);seen=set()
    while node!=head and node not in seen:
        seen.add(node);length=int.from_bytes(c.read(node+0x2c,2,cr3),'little');name=c.read(c.val(node+0x30,cr3),length,cr3).decode('utf-16-le').lower();modules[name]=(c.val(node+0x18,cr3),cr3);node=c.val(node,cr3)
    checked=[]
    for key in ['ntoskrnl.exe','up-win32k.sys','vga.dll','vga.sys','gdi32.dll','user32.dll','ntdll.dll','msvcrt.dll']:
        name=key.removeprefix('up-');base,process=modules[name];m=json.loads((OUT/'gated'/(key+'.json')).read_text());rs=[r for r in allrows if r['module']==key]
        state=list(struct.unpack('<8I',c.read(base+m['state_rva'],32,process)));assert state[0]==(2 if native else 1),(key,state)
        assert state[2]==(0 if native else len(rs)) and state[3]==0,(key,state)
        matches=0;absent=[]
        for r in rs:
            expected=bytes.fromhex(r['original'] if native else r['replacement'])
            try:got=present_read(c,base+r['rva'],len(expected),process)
            except ValueError:absent.append(hex(r['rva']));continue
            assert got==expected,(key,hex(r['rva']),got.hex(),expected.hex());matches+=1
        checked.append(dict(module=key,base=hex(base),state=state[:4],exact_sites=matches,nonresident_sites=absent,approved_sites=len(rs)))
    report=dict(passed=True,label=label,cpu='486' if native else 'Am386DX40',native_originals=native,modules=checked,bugcheck_zero=True,workload_completed=True)
    (ROOT/'reports'/label/'arithmetic-verified.json').write_text(json.dumps(report,indent=2)+'\n');print(report,flush=True)


if __name__=='__main__':verify(sys.argv[1],sys.argv[2]=='native')
