"""Verify loaded final DEC/INC detours using hardware-present user pages only."""
from pathlib import Path
import sys,json,struct
import verify_runtime_v16 as core
from verify_runtime_v17 import PresentCapture
from test_static_386_v14 import rebased
import pefile
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v18'
def main():
    core.OUT=OUT;core.Capture=PresentCapture;core.main()
    c=PresentCapture(sys.argv[1],OUT);family=c.read(0xffdff138,1)[0];expected=1 if family==3 else 2
    metas={kind:{json.loads(p.read_text())['name']:json.loads(p.read_text()) for p in (OUT/'user').glob('*.'+kind+'.json')} for kind in ['increment','decrement']}
    rows={k:[] for k in metas};errors=[];images={}
    for proc in c.summary['processes']:
        ep=int(proc['eprocess'],16);cr3=c.val(ep+0x18)
        try:
            peb=c.val(ep+0x18c);ldr=c.val(peb+0xc,cr3);head=ldr+0xc;node=c.val(head,cr3);seen=set()
            while node!=head and node not in seen and len(seen)<200:
                seen.add(node);n=struct.unpack('<H',c.read(node+0x2c,2,cr3))[0];assert n<1024
                name=c.read(c.val(node+0x30,cr3),n,cr3).decode('utf-16-le').lower()
                base=c.val(node+0x18,cr3);size=c.val(node+0x20,cr3);node=c.val(node,cr3)
                if not any(name in v for v in metas.values()):continue
                key=(name,base)
                if key not in images:
                    p=pefile.PE(str(OUT/'user'/name));images[key]=(p,rebased(p,base))
                p,want=images[key];assert size==p.OPTIONAL_HEADER.SizeOfImage,(proc['name'],name,'Wrong image size')
                for kind,byname in metas.items():
                    if name not in byname:continue
                    m=byname[name];exact=0;absent=[]
                    for op in m['operations']:
                        for at,length in [(op['rva'],6),(op['stub_rva'],op['stub_size'])]:
                            try:got=c.read(base+at,length,cr3)
                            except ValueError:absent.append(hex(at));continue
                            assert got==want[at:at+length],(proc['name'],name,kind,hex(at));exact+=1
                    try:cache=c.read(base+m['cache_rva'],1,cr3)[0]
                    except ValueError:cache=None
                    assert cache in [None,0,expected],(proc['name'],name,'CPU selector',cache)
                    rows[kind].append({'process':proc['name'],'module':name,'base':hex(base),'exact_ranges':exact,
                        'nonresident_ranges':absent,'cpu_cache':cache,'selector_initialized':cache==expected,'passed':True})
        except (ValueError,UnicodeDecodeError,struct.error) as e:errors.append({'process':proc['name'],'loader_list_unavailable':str(e)})
    path=c.folder/'static-runtime-integrity.json';r=json.loads(path.read_text());r.update(version='v18',loader_list_limits=errors)
    for kind,data in rows.items():
        assert data and sum(x['exact_ranges'] for x in data)>0,('No final resident spans verified',kind)
        loaded={x['module'] for x in data};initialized={x['module'] for x in data if x['selector_initialized']}
        r.update({kind+'_runtime':data,kind+'_loaded_module_count':len(loaded),kind+'_initialized_module_count':len(initialized),
                  kind+'_modules_not_observed':sorted(set(metas[kind])-loaded)})
        print(kind,'loaded',sorted(loaded),'initialized',sorted(initialized),sum(x['exact_ranges'] for x in data),'exact ranges')
    r['limits']='Boot verifies hardware-present spans and readable caches in observed loader lists, not execution of every site. Computed flow and full Windows fault workloads are not exhaustively proved; final-DLL CPL3 tests cover every emitted site. Missing loader pages may leave loaded modules unobserved.'
    path.write_text(json.dumps(r,indent=2)+'\n')
if __name__=='__main__':main()
