"""Only private CPU objects/executable; shared emulator inputs stay read-only."""
import build_rva_profiler_v32 as base
from build_profiler_v34 import HEADER
from pathlib import Path
import inspect
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'superopt-v37/observer'
def main():
    h=HEADER.replace('static void nt4_p32_init(void)',(ROOT/'observer_v37.h').read_text()+'\nstatic void nt4_p32_init(void)',1)
    h=h.replace('static void nt4_p32_flush(void) {','static void nt4_p32_flush(void) {\n    p37_flush();',1)
    source=inspect.getsource(base.main)
    source=source.replace("+'uint32_t nt4_p32_cr3 = cr3;\\n'","+'uint32_t nt4_p32_cr3 = cr3; p37_before(nt4_p32_pc,nt4_p32_cr3);\\n'")
    source=source.replace("+'if (!cpu_state.abrt) nt4_p32_retire", "+'p37_after(); if (!cpu_state.abrt) nt4_p32_retire")
    assert 'p37_before(nt4_p32_pc' in source and "p37_after(); if" in source
    scope=dict(base.__dict__,OUT=OUT,HEADER=h);exec(compile(source,'<private v37 observer build>','exec'),scope);scope['main']()
if __name__=='__main__':main()
