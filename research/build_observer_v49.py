from v49_common import *
import build_rva_profiler_v32 as b,subprocess,re
def main():
    dest=OUT/'observer-r2';dest.mkdir(parents=True,exist_ok=True)
    put(dest/'nt4_profile_v32.h',(REF/'observer-r2/nt4_profile_v32.h').read_bytes());put(dest/'v49_observer.h',(ROOT/'v49_observer.h').read_bytes())
    s=(REF/'observer-r2/386.c').read_text();s=s.replace('#include "nt4_profile_v32.h"','#include "nt4_profile_v32.h"\n#include "v49_observer.h"')
    s=s.replace('p43_before(nt4_p32_pc,nt4_p32_cr3,opcode);','v49_begin(nt4_p32_pc,nt4_p32_cr3,opcode); p43_before(nt4_p32_pc,nt4_p32_cr3,opcode);')
    s=s.replace('p43_after(v43_before_cycles-cycles);','v49_dispatch_done(v43_before_cycles-cycles,cpu_state.abrt); p43_after(v43_before_cycles-cycles);')
    s=s.replace('vector = x86_external_interrupt_vector();','vector = x86_external_interrupt_vector();v49_irq(vector);')
    s=s.replace('cpu_bus_retire(ins_cycles, ins_tsc);','cpu_bus_retire(ins_cycles, ins_tsc);v49_commit();')
    # Fetch-fault paths have no dispatch callback: reset observational state.
    s=s.replace('int ins_fetch_fault = 0;','int ins_fetch_fault = 0;v49_event=-1;v49_active=0;v49_fault=1;')
    put(dest/'386.c',s.encode());lines=(b.BUILD/'build.ninja').read_text().splitlines();cache=(b.BUILD/'CMakeCache.txt').read_text();cc=re.search(r'^CMAKE_C_COMPILER:[^=]+=(.+)$',cache,re.M)[1].strip();cxx=re.search(r'^CMAKE_CXX_COMPILER:[^=]+=(.+)$',cache,re.M)[1].strip();env=dict(os.environ,PATH=str(Path(cc).parent)+';'+os.environ.get('PATH',''))
    _,flags=b.block(lines,'src/cpu/CMakeFiles/cpu.dir/386.c.obj');obj=dest/'386.c.obj'
    r=subprocess.run([cc]+b.args(flags['DEFINES'])+b.args(flags['FLAGS'])+b.args(flags['INCLUDES'])+['-I'+str(dest),'-c',str(dest/'386.c'),'-o',str(obj)],cwd=b.BUILD,env=env,capture_output=True);put(dest/'compile.log',r.stdout+r.stderr);assert r.returncode==0
    rsp=(REF/'observer-r2/link.rsp').read_text();old=str(REF/'observer-r2/386.c.obj').replace('\\','/');assert rsp.count(old)==1;rsp=rsp.replace(old,str(obj).replace('\\','/'));put(dest/'link.rsp',rsp.encode());_,flags=b.block(lines,'src/86Box.exe')
    r=subprocess.run([cxx]+b.args(flags.get('FLAGS',''))+b.args(flags.get('LINK_FLAGS',''))+['@'+str(dest/'link.rsp'),'-o',str(dest/'86Box.exe')],cwd=b.BUILD,env=env,capture_output=True);put(dest/'link.log',r.stdout+r.stderr);assert r.returncode==0
    specs=[]
    for module,at,kind,label in [('shell32.dll',0x29ae,0,'allocation_return'),('shell32.dll',0x29cc,2,'count_init'),('shell32.dll',0x29d3,2,'constructed'),('shell32.dll',0x2905,1,'increment_call'),('shell32.dll',0x290b,2,'increment_return_reload'),('shell32.dll',0x1f5a,1,'decrement_call'),('shell32.dll',0x1f60,3,'decrement_return'),('shell32.dll',0x1f7f,3,'free_call'),('shell32.dll',0x1f85,3,'free_return'),('gdi32.dll',0xb5ed,0,'GDI_cache_pointer_publication'),('gdi32.dll',0x2ec8,1,'GDI_lock_CAS_call'),('gdi32.dll',0x2ece,0,'GDI_lock_CAS_return'),('gdi32.dll',0x2f99,4,'GDI_unlock'),('gdi32.dll',0x2f9f,0,'GDI_consumer_return')]:
        from capstone import Cs,CS_ARCH_X86,CS_MODE_32
        path=REF/'consumer-images'/module;q=pe(path.read_bytes());i=next(Cs(CS_ARCH_X86,CS_MODE_32).disasm(q.get_data(at,15),at));specs.append(dict(module=module,rva=at,pc=q.OPTIONAL_HEADER.ImageBase+at,kind=kind,label=label,bytes=i.bytes.hex(),reg=0,width=32,image_sha256=sha(path)))
    for row in read(PREV/'pretrace-contract-r2.json')['targets'][3:]:specs.append(dict(row,label='multiply',kind=5))
    put(OUT/'consumer-targets.txt',''.join(f"{x['pc']:x} {len(bytes.fromhex(x['bytes']))} {x['kind']} {x['reg']} {x['width']} {x['bytes']}\n"for x in specs).encode())
    emit('observer-contract-r2.json',dict(exe_sha256=sha(dest/'86Box.exe'),source_sha256=sha(dest/'386.c'),header_sha256=sha(dest/'v49_observer.h'),targets=specs,
        post_bus_retire_timestamp=True,pre_dispatch_and_after_dispatch_registers=True,body_fault_status=True,hardware_IRQ_delivery_only=True,DPC_execution_classification=False,
        kernel_thread_publication_not_exact_switch_boundary=True,guest_writes=False,guest_cycles_written=False,qualification_required=True))
    print('v49 observer built',len(specs),'targets',flush=True)
if __name__=='__main__':main()
