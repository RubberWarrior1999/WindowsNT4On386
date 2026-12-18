"""Read-only v17 kernel/CSRSRV regression and loaded caller-byte verification."""
from pathlib import Path
import sys,json,struct
import verify_runtime_v16 as previous
from analyze_static_runtime_v14 import Capture
from test_static_386_v14 import rebased
import pefile
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v17'
class PresentCapture(Capture):
    def physical(self,a,c=0x30000):
        # For user images, verify only hardware-present pages. A software
        # PTE may encode a prototype pointer, whose bit 11 cannot alone be
        # treated as a resident transition PFN by the older capture helper.
        if a<0x80000000:
            pd=struct.unpack_from('<I',self.data,c+(a>>22)*4)[0]
            if not pd&1:raise ValueError('User PDE not hardware-present '+hex(a))
            if not pd&0x80:
                pt=struct.unpack_from('<I',self.data,(pd&~4095)+((a>>12)&1023)*4)[0]
                if not pt&1:raise ValueError('User page not hardware-present '+hex(a))
        return super().physical(a,c)
def main():
    previous.OUT=OUT;previous.Capture=PresentCapture;previous.main()
    c=PresentCapture(sys.argv[1],OUT);family=c.read(0xffdff138,1)[0];expected=1 if family==3 else 2
    metas={json.loads(p.read_text())['name']:json.loads(p.read_text()) for p in (OUT/'user').glob('*.increment.json')}
    binaries={};rows=[];errors=[]
    for proc in c.summary['processes']:
        ep=int(proc['eprocess'],16);cr3=c.val(ep+0x18)
        try:
            peb=c.val(ep+0x18c);ldr=c.val(peb+0xc,cr3);head=ldr+0xc;node=c.val(head,cr3);seen=set()
            while node!=head and node not in seen and len(seen)<200:
                seen.add(node);length=struct.unpack('<H',c.read(node+0x2c,2,cr3))[0];assert length<1024
                name=c.read(c.val(node+0x30,cr3),length,cr3).decode('utf-16-le').lower()
                base=c.val(node+0x18,cr3);size=c.val(node+0x20,cr3);node=c.val(node,cr3)
                if name not in metas:continue
                m=metas[name]
                if name not in binaries:binaries[name]=pefile.PE(str(OUT/'user'/name))
                p=binaries[name];assert size==p.OPTIONAL_HEADER.SizeOfImage,(proc['name'],name,'Wrong loaded image size')
                want=rebased(p,base);exact=0;absent=[]
                for op in m['operations']:
                    for at,n in [(op['rva'],6),(op['stub_rva'],op['stub_size'])]:
                        try:got=c.read(base+at,n,cr3)
                        except ValueError:absent.append(hex(at));continue
                        assert got==want[at:at+n],(proc['name'],name,hex(at));exact+=1
                try:cache=c.read(base+m['cache_rva'],1,cr3)[0]
                except ValueError:cache=None
                assert cache in [None,0,expected],(proc['name'],name,'Incorrect CPU route',cache)
                rows.append({'process':proc['name'],'module':name,'actual_base':hex(base),'exact_ranges':exact,
                             'nonresident_ranges':absent,'cache':cache,'selector_initialized':cache==expected,'passed':True})
        except (ValueError,UnicodeDecodeError,struct.error) as error:
            errors.append({'process':proc['name'],'loader_list_unavailable':str(error)})
    assert rows and sum(x['exact_ranges'] for x in rows)>0,'No loaded Increment module verified'
    loaded={x['module'] for x in rows};initialized={x['module'] for x in rows if x['selector_initialized']}
    path=c.folder/'static-runtime-integrity.json';report=json.loads(path.read_text())
    report.update(version='v17',increment_runtime=rows,increment_loaded_module_count=len(loaded),
                  increment_initialized_module_count=len(initialized),increment_modules_not_observed=sorted(set(metas)-loaded),
                  loader_list_limits=errors,
                  limits='Idle boots verify hardware-present spans and cache values only. Unavailable loader-list pages can leave loaded modules unobserved. Every admitted site has separate final-DLL CPL3 tests; individual per-site execution is not claimed as a boot workload.')
    path.write_text(json.dumps(report,indent=2)+'\n')
    print('Increment modules loaded:',sorted(loaded),'initialized:',sorted(initialized),sum(x['exact_ranges'] for x in rows),'exact ranges')
if __name__=='__main__':main()
