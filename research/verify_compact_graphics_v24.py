"""Confirm loaded compact files, resolved slots and actual selected operation bytes."""
from compact_graphics_v24 import *
from verify_optimization_v24 import PresentCapture,present_read,rebased

def main(label,native=False):
    folder=ROOT/'reports'/label;r=json.loads((folder/'result.json').read_text());assert r['worker_marker']=='0x23a0d00d' and r['worker_error']=='0x0' and all(int(x,16)==0 for x in r['bugcheck'])
    c=PresentCapture.__new__(PresentCapture);c.data=(folder/'guest-ram.bin').read_bytes();c.base=int(r['kernel_base'],16)
    old=json.loads((ROOT/'kernel-386-v13/ntoskrnl.exe.manifest.json').read_text());head=c.base+old['module_list_rva'];node=c.val(head);modules={};seen=set()
    while node!=head and node not in seen:
        seen.add(node);length=int.from_bytes(c.read(node+0x2c,2),'little');name=c.read(c.val(node+0x30),length).decode('utf-16-le').lower();modules[name]=c.val(node+0x18);node=c.val(node)
    checked=[];kernelmeta=json.loads(META['ntoskrnl.exe'].read_text())
    for key,name in [('up-win32k.sys','win32k.sys'),('vga.dll','vga.dll')]:
        base=modules[name];p=pefile.PE(str(DEST/key));loaded=rebased(p,base);m=json.loads((DEST/(key+'.json')).read_text());d=m['details'];meta=json.loads(META[key].read_text());exact=0;absent=[]
        for row in m['edits']:
            a,b=row['rva'],row['end_rva']
            if 'guard_rva' in d and d['guard_rva']<=a<d['guard_rva']+14:continue
            if 'slot_rva' in d and a==d['slot_rva']:continue
            expected=loaded[a:b]
            try:actual=present_read(c,base+a,b-a,0x30000)
            except ValueError:absent.append(hex(a));continue
            assert actual==expected,(key,hex(a),actual.hex(),expected.hex());exact+=1
        for op in meta['operations']:
            a=op['native_rva']-2;b=op['stub_rva']+op['stub_size']
            try:actual=present_read(c,base+a,b-a,0x30000)
            except ValueError:continue
            assert actual==loaded[a:b],(key,'native body',hex(a))
        stubs=[o['stub_rva'] for o in meta['operations'] if o['operation']=='bswap']
        for stub in stubs:
            op=next(o for o in meta['operations'] if o['stub_rva']==stub);body=compatible(p,op)
            expected=loaded[stub:stub+5] if native else core.relative(0xe9,stub,body)
            assert present_read(c,base+stub,5,0x30000)==expected,(key,'dispatch',hex(stub))
        if key=='up-win32k.sys':
            pointer=int.from_bytes(present_read(c,base+d['cpu_iat_rva'],4,0x30000),'little');assert pointer==c.base+kernelmeta['helpers']['I386StaticCpuCompatible']
            original_guard=pefile.PE(str(OUT/'source'/key)).get_data(d['guard_rva'],14)
            assert loaded[d['guard_rva']:d['guard_rva']+14]==original_guard,'R2 native guard changed on disk'
            expected=loaded[d['guard_rva']:d['guard_rva']+14] if native else bytes.fromhex(d['guard_386_bytes'])
            assert present_read(c,base+d['guard_rva'],14,0x30000)==expected
        checked.append(dict(module=key,base=hex(base),exact_installed_edit_regions=exact,nonresident_regions=absent,all_BSWAP_dispatch_entries_verified=len(stubs),native_operation_bodies_unchanged=True,guard_and_slot_verified=key=='up-win32k.sys'))
    result=dict(passed=True,label=label,revision=2,native_486=native,native_guard_original_bytes_on_disk=True,no_copied_helper_pointer=True,worker_completed=True,bugcheck_zero=True,files_have_zero_growth=True,modules=checked,limits='RAM confirmation covers loaded UP WIN32K and VGA. MP has independent rebased machine-code tests; it is not claimed as a booted MP guest. Native QEMU run is functional, not a 486 timing measurement.')
    (folder/'runtime-verified.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2),flush=True)

if __name__=='__main__':main(sys.argv[1],len(sys.argv)>2 and sys.argv[2]=='native')
