"""Private byte-layer observer; no modifications to the shared 86Box build."""
import build_rva_profiler_v32 as base
from build_profiler_v34 import HEADER
from pathlib import Path
import inspect,os
TAG=os.environ.get('NT4_LAYERS38_TAG','');assert TAG in ['', '-r2']
ROOT=Path(__file__).resolve().parent;OUT=ROOT/('superopt-v38/observer'+TAG)
def main():
    extra=(ROOT/'observer_v37.h').read_text()+'\n'+(ROOT/'layers_v38.h').read_text()
    h=HEADER.replace('static void nt4_p32_init(void)',extra+'\nstatic void nt4_p32_init(void)',1)
    h=h.replace('static void nt4_p32_flush(void) {','static void nt4_p32_flush(void) {\n    p37_flush();p38_flush();',1)
    source=inspect.getsource(base.main).replace("+'uint32_t nt4_p32_cr3 = cr3;\\n'","+'uint32_t nt4_p32_cr3 = cr3; p37_before(nt4_p32_pc,nt4_p32_cr3);p38_before(nt4_p32_pc,nt4_p32_cr3);\\n'")
    source=source.replace("+'if (!cpu_state.abrt) nt4_p32_retire", "+'p37_after();p38_after(); if (!cpu_state.abrt) nt4_p32_retire")
    assert 'p38_before(nt4_p32_pc' in source
    scope=dict(base.__dict__,OUT=OUT,HEADER=h);exec(compile(source,'<private v38 layers build>','exec'),scope);scope['main']()
if __name__=='__main__':main()
