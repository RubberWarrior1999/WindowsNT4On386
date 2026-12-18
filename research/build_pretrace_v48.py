"""Bounded, pre-dispatch, byte-attested operand observations; not a timing reference."""
from v48_common import *
import build_rva_profiler_v32 as b,subprocess,re
HEADER=r'''
typedef struct{uint32_t pc,reg,width,kind,n;uint8_t bytes[32];}v48_target;
static v48_target v48_targets[16];static int v48_n,v48_init;static uint64_t v48_steps,v48_events;static FILE*v48_file;
static void v48_pre(uint32_t pc,uint32_t dir){
 if(!v48_init){v48_init=1;const char*cfg=getenv("NT4_V48_TARGETS"),*out=getenv("NT4_V48_PRETRACE");if(cfg&&out){FILE*f=fopen(cfg,"rb");if(f){while(v48_n<16){v48_target*t=&v48_targets[v48_n];char hex[65];if(fscanf(f,"%x %u %u %u %u %64s",&t->pc,&t->reg,&t->width,&t->kind,&t->n,hex)!=6)break;if(t->reg>7||t->n>32||strlen(hex)!=t->n*2)break;for(unsigned j=0;j<t->n;j++){unsigned x=0;sscanf(hex+j*2,"%2x",&x);t->bytes[j]=x;}v48_n++;}fclose(f);v48_file=fopen(out,"wb");}}}
 if(!v48_file||!v48_n)return;v48_steps++;if(!(v48_steps&((1u<<20)-1)))fflush(v48_file);
 for(int id=0;id<v48_n;id++){v48_target*t=&v48_targets[id];if(t->pc!=pc)continue;int match=1;for(unsigned j=0;j<t->n;j++){uint8_t x;if(!p34_byte(pc+j,dir,&x)||x!=t->bytes[j]){match=0;break;}}if(!match)continue;
  if(v48_events++>=20000){if(v48_events==20001){fprintf(v48_file,"{\"truncated\":true}\n");fflush(v48_file);}return;}
  uint32_t regs[8]={EAX,ECX,EDX,EBX,ESP,EBP,ESI,EDI},operand=0,value=0,ok=0;
  if(t->kind==0){if(p44_u32(ESP,dir,&operand))ok=p44_u32(operand,dir,&value);}else{value=regs[t->reg];if(t->width==16)value&=65535;ok=1;}
  p44_identity x=p44_identify(dir);
  fprintf(v48_file,"{\"id\":%d,\"pc\":%u,\"cr3\":%u,\"tsc\":%" PRIu64 ",\"cpl\":%u,\"operand\":%u,\"value\":%u,\"readable\":%u,\"regs\":[",id,pc,dir,tsc,p44_cpl(),operand,value,ok);
  for(int k=0;k<8;k++)fprintf(v48_file,"%s%u",k?",":"",regs[k]);
  fprintf(v48_file,"],\"identity\":[%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u]}\n",x.pe,x.vm,x.selector,x.kthread,x.eprocess,x.pid,x.tid,x.pbirthlo,x.pbirthhi,x.tbirthlo,x.tbirthhi,x.status);
 }
}
'''
def main():
    dest=OUT/'pretrace-r2';dest.mkdir(exist_ok=True);put(dest/'nt4_profile_v32.h',(REF/'observer-r2/nt4_profile_v32.h').read_bytes());put(dest/'v48_pretrace.h',HEADER.replace('x.tbirthhi,x.status);','x.tbirthhi,x.status);fflush(v48_file);').encode())
    text=(REF/'observer-r2/386.c').read_text();anchor='#include "nt4_profile_v32.h"';assert text.count(anchor)==1;text=text.replace(anchor,anchor+'\n#include "v48_pretrace.h"')
    call='p43_before(nt4_p32_pc,nt4_p32_cr3,opcode);';assert text.count(call)==1;text=text.replace(call,'v48_pre(nt4_p32_pc,nt4_p32_cr3); '+call);put(dest/'386.c',text.encode())
    lines=(b.BUILD/'build.ninja').read_text().splitlines();cache=(b.BUILD/'CMakeCache.txt').read_text();cc=re.search(r'^CMAKE_C_COMPILER:[^=]+=(.+)$',cache,re.M)[1].strip();cxx=re.search(r'^CMAKE_CXX_COMPILER:[^=]+=(.+)$',cache,re.M)[1].strip();env=dict(os.environ,PATH=str(Path(cc).parent)+';'+os.environ.get('PATH',''))
    _,flags=b.block(lines,'src/cpu/CMakeFiles/cpu.dir/386.c.obj');obj=dest/'386.c.obj'
    r=subprocess.run([cc]+b.args(flags['DEFINES'])+b.args(flags['FLAGS'])+b.args(flags['INCLUDES'])+['-I'+str(dest),'-c',str(dest/'386.c'),'-o',str(obj)],cwd=b.BUILD,env=env,capture_output=True);put(dest/'compile.log',r.stdout+r.stderr);assert r.returncode==0
    rsp=(REF/'observer-r2/link.rsp').read_text();old=str(REF/'observer-r2/386.c.obj').replace('\\','/');assert rsp.count(old)==1;rsp=rsp.replace(old,str(obj).replace('\\','/'));put(dest/'link.rsp',rsp.encode());_,flags=b.block(lines,'src/86Box.exe')
    r=subprocess.run([cxx]+b.args(flags.get('FLAGS',''))+b.args(flags.get('LINK_FLAGS',''))+['@'+str(dest/'link.rsp'),'-o',str(dest/'86Box.exe')],cwd=b.BUILD,env=env,capture_output=True);put(dest/'link.log',r.stdout+r.stderr);assert r.returncode==0
    specs=[];catalog=read(REF/'consumer-catalog.json')['rows'];muls=read(ROOT/'performance-v45/multiply-catalog.json')['rows']
    for module,rva in [('shell32.dll',0x1f5a),('gdi32.dll',0x2ec8),('shell32.dll',0x2905)]:
        r=next(r for r in catalog if r['module']==module and r['rva']==rva);specs.append(dict(module=module,rva=rva,pc=r['image_base']+rva,reg=0,width=32,kind=0,bytes=r['bytes'],image_sha256=r['image_sha256']))
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    for module,window in [('gdi32.dll',0x16d32),('comctl32.dll',0x37c54),('ddraw.dll',0x1b17c),('comdlg32.dll',0xba9d)]:
        r=next(r for r in muls if r['module']==module and r.get('window_rva')==window);path=REF/'sources'/module
        if not path.exists():path=REF/'consumer-images'/module
        assert sha(path)==r['image_sha256'];p=pe(path.read_bytes());i=next(md.disasm(p.get_data(r['rva'],15),r['rva']));reg=i.reg_name(i.operands[1].reg);reg={'ax':'eax','cx':'ecx','dx':'edx','bx':'ebx','si':'esi','di':'edi','bp':'ebp'}.get(reg,reg)
        specs.append(dict(module=module,rva=r['rva'],window_rva=window,pc=p.OPTIONAL_HEADER.ImageBase+r['rva'],reg=['eax','ecx','edx','ebx','esp','ebp','esi','edi'].index(reg),width=i.operands[1].size*8,kind=1,bytes=i.bytes.hex(),image_sha256=r['image_sha256']))
    put(OUT/'pretrace-targets.txt',''.join(f"{s['pc']:x} {s['reg']} {s['width']} {s['kind']} {len(bytes.fromhex(s['bytes']))} {s['bytes']}\n"for s in specs).encode())
    emit('pretrace-contract-r2.json',dict(exe_sha256=sha(dest/'86Box.exe'),source_sha256=sha(dest/'386.c'),header_sha256=sha(dest/'v48_pretrace.h'),targets=specs,
        before_dispatch=True,guest_memory_writes=False,guest_page_ins=False,lifetime_from_pointer_inferred=False,
        process_thread_birth_layout_reused_only_after_NT4_binding=True,allocation_free_epochs_observed=False,performance_reference=False,qualification_required=True))
    print('Pre-dispatch operand observer built for seven exact-byte targets',flush=True)
if __name__=='__main__':main()
