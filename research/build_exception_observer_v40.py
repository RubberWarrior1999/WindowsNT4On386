"""Add a bounded passive exception-record probe to a fresh private executable."""
from pathlib import Path
import inspect
import build_rva_profiler_v32 as base
from build_profiler_v34 import HEADER
ROOT=Path(__file__).resolve().parent

def main():
    out=ROOT/'superopt-v40/observer-exceptions'
    assert not (out/'manifest.json').exists(),'Completed observer is immutable; use a fresh output directory'
    h=(ROOT/'selector_clock_v40.h').read_text()
    h=h.replace('args[4],readable;','args[4],readable,exception[20],context[16],exception_readable,context_readable;')
    h=h.replace('static char p40_output[2048];','static uint32_t p40_exception_pc;static char p40_output[2048];')
    h=h.replace('p40_initialized=1;const char*path=', 'p40_initialized=1;const char*ex=getenv("NT4_EXCEPTION40_PC");if(ex)p40_exception_pc=strtoul(ex,NULL,16);const char*path=')
    needle='e->readable=p40_read(ss+e->esp,dir,(uint8_t*)e->args,16);'
    assert needle in h
    h=h.replace(needle,needle+'if(pc==p40_exception_pc&&e->readable){e->exception_readable=p40_read(e->args[1],dir,(uint8_t*)e->exception,80);e->context_readable=p40_read(e->args[2]+0x9c,dir,(uint8_t*)e->context,64);}')
    needle="fputc('}',f);}fprintf"
    assert needle in h
    h=h.replace(needle,'''fputs(",\\\"exception_record\\\":",f);if(e->exception_readable){fputc('[',f);for(unsigned j=0;j<20;j++)fprintf(f,"%s%u",j?",":"",e->exception[j]);fputc(']',f);}else fputs("null",f);fputs(",\\\"context_gpr_pc\\\":",f);if(e->context_readable){fputc('[',f);for(unsigned j=0;j<16;j++)fprintf(f,"%s%u",j?",":"",e->context[j]);fputc(']',f);}else fputs("null",f);fputc('}',f);}fprintf''')
    combined=HEADER.replace('static void nt4_p32_init(void)',h+'\nstatic void nt4_p32_init(void)',1).replace('static void nt4_p32_flush(void) {','static void nt4_p32_flush(void) {\n p40_flush();',1)
    src=inspect.getsource(base.main).replace("+'uint32_t nt4_p32_cr3 = cr3;\\n'","+'uint32_t nt4_p32_cr3 = cr3; p40_before(nt4_p32_pc,nt4_p32_cr3);\\n'")
    scope=dict(base.__dict__,OUT=out,HEADER=combined);exec(compile(src,'<private exception observation>','exec'),scope);scope['main']()

if __name__=='__main__':main()
