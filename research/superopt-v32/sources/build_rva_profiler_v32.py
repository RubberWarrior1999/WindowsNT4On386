"""Private 86Box profiler executable: rebuild two CPU objects, relink copies.

All source/build inputs of the shared emulator are read-only. Only this NT4
revision's profiler directory receives objects, response files and executable.
"""
from pathlib import Path
import json,re,shlex,subprocess,hashlib,shutil,os,ctypes,sys
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'superopt-v32/profiler';SHARED=ROOT.parent/'86box-eisa-master-local';BUILD=SHARED/'build';SOURCE=SHARED/'source'
HEADER=r'''
#include <inttypes.h>
typedef struct { uint32_t pc, cr3, id; uint64_t hits; } nt4_p32_target;
static nt4_p32_target nt4_p32_targets[4096];
static int nt4_p32_lookup[8192], nt4_p32_count, nt4_p32_initialized;
static uint64_t nt4_p32_retired, nt4_p32_epoch;
static char nt4_p32_output[2048];
static void nt4_p32_init(void) {
    const char *cfg = getenv("NT4_PROFILE_V32_CFG");
    nt4_p32_initialized = 1;
    if (!cfg || strlen(cfg) > 1900) return;
    FILE *f = fopen(cfg, "rb"); if (!f) return;
    memset(nt4_p32_lookup, 0xff, sizeof(nt4_p32_lookup));
    while (nt4_p32_count < 4096) {
        unsigned pc, cr3, id;
        if (fscanf(f, "%x %x %x", &pc, &cr3, &id) != 3) break;
        int slot = (pc * 2654435761U) & 8191;
        while (nt4_p32_lookup[slot] >= 0) slot = (slot + 1) & 8191;
        nt4_p32_targets[nt4_p32_count] = (nt4_p32_target){pc, cr3, id, 0};
        nt4_p32_lookup[slot] = nt4_p32_count++;
    }
    fclose(f);
    snprintf(nt4_p32_output, sizeof(nt4_p32_output), "%s.%s.jsonl", cfg, NT4_PROFILE_ENGINE);
}
static void nt4_p32_flush(void) {
    FILE *f = fopen(nt4_p32_output, "ab"); if (!f) return;
    uint64_t epoch = ++nt4_p32_epoch;
    fprintf(f, "{\"version\":1,\"engine\":\"%s\",\"epoch\":%" PRIu64 ",\"retired_prefix\":%" PRIu64 ",\"targets\":[", NT4_PROFILE_ENGINE, epoch, nt4_p32_retired);
    for (int i = 0; i < nt4_p32_count; ++i) {
        nt4_p32_target *t = &nt4_p32_targets[i];
        fprintf(f, "%s[%u,%u,%u,%" PRIu64 "]", i ? "," : "", t->id, t->pc, t->cr3, t->hits);
    }
    fprintf(f, "],\"end_epoch\":%" PRIu64 "}\n", epoch);
    fclose(f);
}
static inline void nt4_p32_retire(uint32_t pc, uint32_t before_cr3) {
    if (!nt4_p32_initialized) nt4_p32_init();
    if (!nt4_p32_count) return;
    nt4_p32_retired++;
    int slot = (pc * 2654435761U) & 8191;
    while (nt4_p32_lookup[slot] >= 0) {
        nt4_p32_target *t = &nt4_p32_targets[nt4_p32_lookup[slot]];
        if (t->pc == pc && (!t->cr3 || t->cr3 == before_cr3)) t->hits++;
        slot = (slot + 1) & 8191;
    }
    if (!(nt4_p32_retired & ((1U << 20) - 1))) nt4_p32_flush();
}
'''
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def unescape(s):return s.replace('$:',':').replace('$ ',' ').replace('$$','$')
def args(s):return [v[1:-1] if v.startswith('"') and v.endswith('"') else v for v in shlex.split(unescape(s),posix=False)]
def block(lines,target):
 index=next(i for i,l in enumerate(lines) if l.startswith('build '+target+':'));variables={}
 for line in lines[index+1:]:
  if line and not line.startswith(' '):break
  if ' = ' in line:key,value=line.strip().split(' = ',1);variables[key]=unescape(value)
 return lines[index],variables
def main():
 OUT.mkdir(parents=True,exist_ok=True);assert not (OUT/'86Box.exe').exists()
 lines=(BUILD/'build.ninja').read_text().splitlines();cache=(BUILD/'CMakeCache.txt').read_text()
 compiler=re.search(r'^CMAKE_C_COMPILER:[^=]+=(.+)$',cache,re.M)[1].strip();cxx=re.search(r'^CMAKE_CXX_COMPILER:[^=]+=(.+)$',cache,re.M)[1].strip()
 env=dict(os.environ);env['PATH']=str(Path(compiler).parent)+';'+env.get('PATH','');ctypes.windll.kernel32.SetErrorMode(3)
 (OUT/'nt4_profile_v32.h').write_text(HEADER);replacements={};inputs=[]
 for filename,table,engine in [('386.c','x86_2386_opcodes','2386'),('386_dynarec.c','x86_opcodes','modern')]:
  source=SOURCE/'src/cpu'/filename;text=source.read_text();pattern=r'(?m)^(\s*)('+table+r'\[\(opcode \| cpu_state.op32\) & 0x3ff\]\(fetchdat\);)'
  matches=list(re.finditer(pattern,text));assert len(matches)==(1 if engine=='2386' else 4),(filename,len(matches))
  text=text.replace('#include <stdarg.h>',f'#define NT4_PROFILE_ENGINE "{engine}"\n#include "nt4_profile_v32.h"\n#include <stdarg.h>',1) if '#include <stdarg.h>' in text else text
  # Include after all original includes, before the first function body. Standard
  # types/stdlib must be declared before the profiler header.
  text=text.replace(f'#define NT4_PROFILE_ENGINE "{engine}"\n#include "nt4_profile_v32.h"\n','')
  pos=text.index('\n',text.index('#include "386_common.h"'))+1 if '#include "386_common.h"' in text else None
  assert pos is not None,filename
  text=text[:pos]+f'\n#define NT4_PROFILE_ENGINE "{engine}"\n#include "nt4_profile_v32.h"\n'+text[pos:]
  text=re.sub(pattern,lambda m:m[1]+'{ uint32_t nt4_p32_pc = cs + cpu_state.oldpc;\n'+m[1]+'uint32_t nt4_p32_cr3 = cr3;\n'+m[1]+m[2]+'\n'+m[1]+'if (!cpu_state.abrt) nt4_p32_retire(nt4_p32_pc, nt4_p32_cr3); }',text)
  private=OUT/filename;private.write_text(text);target='src/cpu/CMakeFiles/cpu.dir/'+filename+'.obj';_,v=block(lines,target);obj=OUT/(filename+'.obj')
  command=[compiler]+args(v['DEFINES'])+args(v['FLAGS'])+args(v['INCLUDES'])+['-I'+str(OUT),'-c',str(private),'-o',str(obj)]
  if '--link-only' not in sys.argv:
   with (OUT/(filename+'-compile.txt')).open('w') as log:r=subprocess.run(command,cwd=BUILD,stdout=log,stderr=subprocess.STDOUT,env=env)
   assert r.returncode==0,(filename,r.returncode,'see compile log')
  assert obj.exists();replacements[target]=obj;inputs.append(dict(source=str(source),sha256=sha(source),private_source_sha256=sha(private),object_sha256=sha(obj)))
 buildline,v=block(lines,'src/86Box.exe');objects=unescape(buildline.split(': CXX_EXECUTABLE_LINKER__86Box_Release ',1)[1].split(' | ',1)[0]).split();full=[]
 for name in objects:
  path=replacements.get(name,BUILD/name);assert path.exists(),path;full.append(str(path))
 libs=args(v['LINK_LIBRARIES']);libs=[str(BUILD/x) if not x.startswith('-') and not Path(x).is_absolute() and (BUILD/x).exists() else x for x in libs]
 rsp=OUT/'link.rsp';rsp.write_text('\n'.join('"'+a.replace('\\','/').replace('"','\\"')+'"' for a in full+libs));command=[cxx]+args(v.get('FLAGS',''))+args(v.get('LINK_FLAGS',''))+['@'+str(rsp),'-o',str(OUT/'86Box.exe')]
 with (OUT/'link-console.txt').open('w') as log:r=subprocess.run(command,cwd=BUILD,stdout=log,stderr=subprocess.STDOUT,env=env)
 assert r.returncode==0,'Private link failed; see log'
 (OUT/'manifest.json').write_text(json.dumps(dict(experimental_profiler=True,shared_inputs_read_only=True,inputs=inputs,exe_sha256=sha(OUT/'86Box.exe'),header_sha256=sha(OUT/'nt4_profile_v32.h'),object_count=len(objects),engine='86Box private interpreter retirement counters',flush_interval_retired=1<<20,window='power-on through last complete published prefix; suffix not claimed',host_time_not_a_timing_result=True),indent=2)+'\n');print('Private profiler linked',len(objects),'objects',flush=True)
if __name__=='__main__':main()
