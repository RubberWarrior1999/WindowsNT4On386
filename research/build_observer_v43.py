from v43_common import *
import build_rva_profiler_v32 as base,inspect
from build_profiler_v34 import HEADER

def main():
    dest=OUT/os.environ.get('V43_OBSERVER_DIR','observer-r3');h=(ROOT/'ud_profiler_v43.h').read_text(encoding='utf-8')
    combined=HEADER.replace('static void nt4_p32_init(void)',h+'\nstatic void nt4_p32_init(void)',1).replace('static void nt4_p32_flush(void) {','static void nt4_p32_flush(void) {\n p43_flush();',1)
    src=inspect.getsource(base.main)
    src=src.replace("('386.c','x86_2386_opcodes','2386'),('386_dynarec.c','x86_opcodes','modern')","('386.c','x86_2386_opcodes','2386'),('386_dynarec.c','x86_opcodes','modern'),('386_common.c','NONE','common')")
    anchor="matches=list(re.finditer(pattern,text));assert len(matches)==(1 if engine=='2386' else 4),(filename,len(matches))"
    replacement="""if engine=='common':
   text=text.replace('x86_int(int num)\\n{','x86_int(int num)\\n{\\n    if(num==6 && !x86_int_external)nt4_ud43_signal();',1)
   text=text.replace('int x86_int_external = 0;','extern void nt4_ud43_signal(void);\\nint x86_int_external = 0;',1)
   private=OUT/filename;private.write_text(text);target='src/cpu/CMakeFiles/cpu.dir/'+filename+'.obj';_,v=block(lines,target);obj=OUT/(filename+'.obj')
   command=[compiler]+args(v['DEFINES'])+args(v['FLAGS'])+args(v['INCLUDES'])+['-I'+str(OUT),'-c',str(private),'-o',str(obj)]
   with (OUT/(filename+'-compile.txt')).open('w') as log:r=subprocess.run(command,cwd=BUILD,stdout=log,stderr=subprocess.STDOUT,env=env)
   assert r.returncode==0,(filename,r.returncode);replacements[target]=obj;inputs.append(dict(source=str(source),sha256=sha(source),private_source_sha256=sha(private),object_sha256=sha(obj)));continue
  matches=list(re.finditer(pattern,text));assert len(matches)==(1 if engine=='2386' else 4),(filename,len(matches))"""
    assert anchor in src;src=src.replace(anchor,replacement)
    src=src.replace("f'\\n#define NT4_PROFILE_ENGINE", "f'\\n'+('#define NT4_43_MAIN 1\\n' if engine=='2386' else '')+f'#define NT4_PROFILE_ENGINE")
    src=src.replace("+'uint32_t nt4_p32_cr3 = cr3;\\n'","+'uint32_t nt4_p32_cr3 = cr3; p43_before(nt4_p32_pc,nt4_p32_cr3,opcode); int v43_before_cycles=cycles;\\n'")
    src=src.replace("+'if (!cpu_state.abrt) nt4_p32_retire","+'p43_after(v43_before_cycles-cycles); if (!cpu_state.abrt) nt4_p32_retire")
    scope=dict(base.__dict__,OUT=dest,HEADER=combined);exec(compile(src,'<v43 private UD delivery counters>','exec'),scope);scope['main']()
    emit(dest.name+'-contract.json',dict(exe_sha256=sha(dest/'86Box.exe'),real_vector6_hook=True,external_interrupt_vector6_excluded=True,unknown_UD_kind=99,phase_magic=0x43a0d00d,
      ring3_identity=['CR3','FS-base'],bytes='opcode and ModRM prefix, not full operand encoding or full image identity',
      max_keys_per_engine=8192,unknown_and_overflow_explicit=True,opcode_debit_excludes_outer_loop=True,
      return_ticks='inclusive until first same-CR3/same-TEB CPL3 dispatch, includes scheduling and faults; not exclusive handler cost',
      PSE_and_unmapped_pages='UNKNOWN; no guest page-in',physical_hardware=False,calibration_required=True))

if __name__=='__main__':main()
