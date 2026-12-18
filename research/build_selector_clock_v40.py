from pathlib import Path
import inspect
import build_rva_profiler_v32 as base
from build_profiler_v34 import HEADER
ROOT=Path(__file__).resolve().parent
def main():
    out=ROOT/'superopt-v40/observer';out.parent.mkdir(exist_ok=True)
    assert not (out/'manifest.json').exists(),'Completed observer is immutable; use a fresh output directory'
    h=HEADER.replace('static void nt4_p32_init(void)',(ROOT/'selector_clock_v40.h').read_text()+'\nstatic void nt4_p32_init(void)',1).replace('static void nt4_p32_flush(void) {','static void nt4_p32_flush(void) {\n p40_flush();',1)
    source=inspect.getsource(base.main).replace("+'uint32_t nt4_p32_cr3 = cr3;\\n'","+'uint32_t nt4_p32_cr3 = cr3; p40_before(nt4_p32_pc,nt4_p32_cr3);\\n'")
    assert 'p40_before(nt4_p32_pc' in source
    scope=dict(base.__dict__,OUT=out,HEADER=h);exec(compile(source,'<v40 private checkpoint clock>','exec'),scope);scope['main']()
if __name__=='__main__':main()
