"""New canonical-template costs; these are not frequencies or API speedups."""
from v45_common import *
from multiply_factory_v45 import variants,rank,choose,base,md
import measure_native_v43 as previous,inspect,collections
from calibrate_observer_v44 import setup

def main():
    frequency=collections.Counter()
    for name in ['gdi32.dll','user32.dll','win32k.sys','kernel32.dll','ntdll.dll','ntoskrnl.exe']:
        p=pe((REF/'sources'/name).read_bytes())
        for sec in p.sections:
            if not sec.Characteristics&0x20000000:continue
            md.skipdata=True
            for i in md.disasm(sec.get_data(),sec.VirtualAddress):
                if i.mnemonic=='imul'and len(i.operands)==3 and i.operands[2].type==2 and i.operands[0].size==4:frequency[i.operands[2].imm]+=1
    constants=[k for k,n in frequency.most_common()if k!=0 and abs(k)<4096][:8];rows=[]
    for k in constants:
        original=base.engine.s.d.asm(f'imul eax,ebx,{k};cmp eax,ecx',0)
        for c in sorted(choose(k),key=lambda c:(rank(c),c))[:2]:
            code=c+base.engine.s.d.asm('cmp eax,ecx',0);proof=base.engine.prove(original,code);assert proof['proved']
            rows.append((f'k{k}-{len(c)}bytes',original.hex(),code.hex(),[]))
    emit('multiply-PIT-plan.json',dict(constants=constants,static_byte_disassembly_frequency=dict(frequency),static_frequency_not_execution_frequency=True,pairs=rows,reference_backend_unchanged=True))
    for batch in range(0,len(rows),6):
        cases=[('A-A-control','89d83bc1','89d83bc1',[])]+rows[batch:batch+6];label='multiply-batch-r2-'+str(batch//6)
        source=inspect.getsource(previous.main);start=source.index('    prefix=');end=source.index('    rows=',start);source=source[:start]+'    prefix=b""\n    cases='+repr(cases)+'\n'+source[end:]
        source=source.replace("'calibration-results.json'","'calibration-results-r2.json'")
        source=source.replace("read(OUT/'calibration-results-r2.json')","read(REF/'calibration-results-r2.json')")
        source=source.replace("'native-ring0'",repr(label+'-ROM')).replace("'native-measurements'",repr(label)).replace("'native-PIT-results.json'",repr(label+'-results.json')).replace("b'30000 0 0 be\\n'","b'10000 0 0 b8\\n'")
        scope=dict(previous.__dict__,OUT=OUT,ROOT=ROOT,REF=REF,setup=setup,emit=emit,put=put,read=read)
        exec(compile(source,'<v45 bounded multiply cost batch>','exec'),scope);scope['main']()
    emit('multiply-PIT-complete.json',dict(batches=(len(rows)+5)//6,pairs=len(rows),five_CPU_profiles=True,canonical_register_templates=True,actual_NT4_API_speedup=False))

if __name__=='__main__':main()
