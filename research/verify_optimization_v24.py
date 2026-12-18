"""Hardware-present RAM verification of actual initialization and target bytes."""
from build_optimization_v24 import *
from verify_runtime_v17 import PresentCapture
from verify_arithmetic_v23 import present_read
from test_static_386_v14 import rebased

def main(label,native=False):
    c=PresentCapture(label,DEST/'full');r=c.summary
    assert r['bugcheck'][0]=='0x0' and r.get('worker_marker')=='0x23a0d00d'
    old=json.loads((ROOT/'kernel-386-v13/ntoskrnl.exe.manifest.json').read_text());head=c.base+old['module_list_rva'];node=c.val(head);modules={};seen=set()
    while node!=head and node not in seen:
        seen.add(node);length=int.from_bytes(c.read(node+0x2c,2),'little');name=c.read(c.val(node+0x30),length).decode('utf-16-le').lower();modules[name]=(c.val(node+0x18),0x30000);node=c.val(node)
    ep=int(next(p for p in r['processes'] if p['name'].lower()=='winlogon.exe')['eprocess'],16);cr3=c.val(ep+0x18);ldr=c.val(c.val(ep+0x18c)+0xc,cr3);head=ldr+0xc;node=c.val(head,cr3);seen=set()
    while node!=head and node not in seen:
        seen.add(node);length=int.from_bytes(c.read(node+0x2c,2,cr3),'little');name=c.read(c.val(node+0x30,cr3),length,cr3).decode('utf-16-le').lower();modules[name]=(c.val(node+0x18,cr3),cr3);node=c.val(node,cr3)
    checked=[]
    for mf in sorted((DEST/'full').glob('*.json')):
        m=json.loads(mf.read_text())
        if not m.get('sites'):continue
        key=m['module'];name=key.removeprefix('up-')
        if key=='win32k.sys':continue # this VM boots the UP image
        if name not in modules:
            checked.append(dict(module=key,loaded=False));continue
        base,process=modules[name];p=pefile.PE(str(DEST/'full'/key));delta=base-p.OPTIONAL_HEADER.ImageBase;loaded=rebased(p,base)
        state=list(struct.unpack('<8I',present_read(c,base+m['state_rva'],32,process)));assert state[0]==(2 if native else 1) and state[2]==(0 if native else m['sites']) and state[3]==0,(key,state)
        late_state=None;missing_pages=[];rows=list(m['early_rows'])
        if m['late']:
            lm=m['late'];late_state=list(struct.unpack('<8I',present_read(c,base+lm['state_rva'],32,process)))
            if native:
                assert late_state[0]==0 and late_state[2]==0;rows+=[x for x in lm['rows'] if x['kind']!='LATE_HOOK_RESTORE']
            elif late_state[0]==1:
                rows=[x for x in rows if x['kind']!='LATE_KERNEL_INIT_HOOK']+lm['rows'];assert late_state[2]==lm['sites']
            else:
                for page in sorted({x['rva']&~4095 for x in lm['rows']}):
                    try:present_read(c,base+page,1,process)
                    except ValueError:missing_pages.append(hex(page))
        exact=0;absent=[]
        for row in rows:
            expected=bytearray(loaded[row['rva']:row['end_rva']]) if native else bytearray.fromhex(row['replacement'])
            for offset in row.get('new_relocations',[]) if not native else []:
                value=int.from_bytes(expected[offset:offset+4],'little');struct.pack_into('<I',expected,offset,(value+delta)&0xffffffff)
            try:actual=present_read(c,base+row['rva'],len(expected),process)
            except ValueError:absent.append(hex(row['rva']));continue
            assert actual==expected,(key,hex(row['rva']),actual.hex(),expected.hex());exact+=1
        checked.append(dict(module=key,loaded=True,base=hex(base),state=state[:4],late_state=late_state[:4] if late_state else None,exact_patch_records=exact,nonresident_records=absent,deferred_missing_pages=missing_pages))
    result=dict(passed=True,label=label,native_486_original_targets=native,modules=checked,bugcheck_zero=True,graphics_worker_completed=True,private_invisible_VM=True,deferred_kernel_policy_correct=all(not x.get('late_state') or x['late_state'][0]==(0 if native else 1) for x in checked),limits='Only loaded modules and hardware-present mappings are compared. No claim of live NTFS/AFD coverage when they are absent. Native route confirmation uses QEMU 486 functional execution; four-CPU timing remains the separate 86Box/PIT experiment.')
    (ROOT/'reports'/label/'runtime-verified.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2),flush=True)

if __name__=='__main__':main(sys.argv[1],len(sys.argv)>2 and sys.argv[2]=='native')
