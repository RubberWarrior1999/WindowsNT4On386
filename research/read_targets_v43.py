from read_profiler_v43 import *

class TargetReader(ProfilerReader):
    def __init__(self):
        super().__init__();text=subprocess.run([str(runtime.prof.DEPS/'bin/nm.exe'),'-an','--defined-only',str(self.exe)],capture_output=True,text=True,check=True).stdout
        symbols={}
        for line in text.splitlines():
            parts=line.split()
            if len(parts)==3:symbols.setdefault(parts[2],[]).append(int(parts[0],16)-self.image_base)
        self.tables=[];anchors=sorted(symbols['nt4_p32_output'])
        for i,a in enumerate(anchors):
            end=anchors[i+1] if i+1<len(anchors) else a+0x280000;table={'nt4_p32_output':a}
            for key in ['nt4_p32_targets','nt4_p32_count','nt4_p32_retired']:
                found=[v for v in symbols[key] if a<=v<end];assert len(found)==1;table[key]=found[0]
            self.tables.append(table)
        header=(OUT/'observer-r4/nt4_profile_v32.h').read_text(encoding='utf-8')
        context=re.search(r'typedef struct \{ uint32_t cr3; uint64_t hits; \} p34_context;',header).group(0)
        target=re.search(r'typedef struct \{ uint32_t pc,cr3,id,n;.*?\} nt4_p32_target;',header).group(0)
        src='#include <stdint.h>\n#include <stddef.h>\n'+context+'\n'+target+'\n_Static_assert(sizeof(nt4_p32_target)==376,"size");\n_Static_assert(offsetof(nt4_p32_target,attempts)==80,"attempts");\n_Static_assert(offsetof(nt4_p32_target,contexts)==120,"contexts");\n'
        lab=OUT/'target-reader-r4';put(lab/'layout.c',src.encode());env=dict(os.environ);env['PATH']=str(runtime.prof.DEPS/'bin')+';'+env.get('PATH','')
        if not (lab/'layout.obj').exists():
            result=subprocess.run([str(runtime.prof.DEPS/'bin/gcc.exe'),'-c',str(lab/'layout.c'),'-o',str(lab/'layout.obj')],env=env,capture_output=True);put(lab/'layout.log',result.stdout+result.stderr);assert result.returncode==0
        put(lab/'binding.json',(json.dumps(dict(exe_sha256=self.digest,header_sha256=sha(OUT/'observer-r4/nt4_profile_v32.h'),tables=self.tables,target_size=376,compiler_checked=True),indent=2)+'\n').encode())
    def additional_snapshot(self,handle,base,result):
        readmem=lambda at,n:runtime.prof.helper.probe.read(handle,at,n);tables=[]
        for binding in self.tables:
            count=struct.unpack('<I',readmem(base+binding['nt4_p32_count'],4))[0];assert count<=4096
            path=readmem(base+binding['nt4_p32_output'],2048).split(b'\0',1)[0].decode('utf-8',errors='replace')
            raw=readmem(base+binding['nt4_p32_targets'],count*376) if count else b'';rows=[]
            for n in range(count):
                x=struct.unpack_from('<4I64s5Q',raw,n*376);assert x[3]<=64
                contexts=[struct.unpack_from('<I4xQ',raw,n*376+120+i*16) for i in range(16)];contexts=[list(c) for c in contexts if c[1]]
                rows.append(dict(pc=x[0],cr3_filter=x[1],id=x[2],expected=x[4][:x[3]].hex(),attempts=x[5],hits=x[6],mismatch=x[7],unreadable=x[8],context_overflow=x[9],contexts=contexts,
                   transient_counter_update=x[5]!=x[6]+x[7]+x[8] or x[6]!=sum(c[1] for c in contexts)+x[9]))
            tables.append(dict(path=path,rows=rows,dispatches=struct.unpack('<Q',readmem(base+binding['nt4_p32_retired'],8))[0]))
        result['targets43_live']=dict(tables=tables,coherent_host_pause=True,metric='byte-attested post-dispatch observations; not proof of instruction retirement')

def setup_full(vm,folder):return setup_windows(vm,folder,TargetReader)

if __name__=='__main__':print(TargetReader().digest)
