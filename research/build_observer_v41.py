from v41_common import *
import build_rva_profiler_v32 as base
from build_profiler_v34 import HEADER
import inspect

def main():
    dest=OUT/'observer';assert not (dest/'manifest.json').exists()
    h=(ROOT/'selector_clock_v40.h').read_text()
    h=h.replace('uint64_t tick;} p40_event;','uint64_t tick; int64_t opcode_cycles; uint32_t after_pc,after_cr3,retired;} p40_event;')
    h=h.replace('static void p40_before(', 'static uint32_t p41_first;\nstatic void p40_before(')
    h=h.replace('if(!p40_initialized)p40_init();','p41_first=p40_count_events;if(!p40_initialized)p40_init();')
    at='static void p40_flush(void)'
    after='''static void p41_after(int before_cycles){for(uint32_t i=p41_first;i<p40_count_events;i++){p40_event*e=&p40_events[i];e->opcode_cycles=(int64_t)before_cycles-(int64_t)cycles;e->after_pc=cs+cpu_state.pc;e->after_cr3=cr3;e->retired=!cpu_state.abrt;}}
'''
    h=h.replace(at,after+at)
    old="else fputs(\"null\",f);fputc('}',f);"
    new='else fputs("null",f);fprintf(f,",\\\"opcode_cycles\\\":%" PRId64 ",\\\"retired\\\":%u,\\\"after_pc\\\":%u,\\\"after_cr3\\\":%u}",e->opcode_cycles,e->retired,e->after_pc,e->after_cr3);'
    assert old in h;h=h.replace(old,new)
    header=HEADER.replace('static void nt4_p32_init(void)',h+'\nstatic void nt4_p32_init(void)',1).replace('static void nt4_p32_flush(void) {','static void nt4_p32_flush(void) {\n p40_flush();',1)
    source=inspect.getsource(base.main)
    before="+'uint32_t nt4_p32_cr3 = cr3;\\n'";assert before in source
    source=source.replace(before,"+'uint32_t nt4_p32_cr3 = cr3; p40_before(nt4_p32_pc,nt4_p32_cr3); int p41_cycles = cycles;\\n'")
    after0="+'if (!cpu_state.abrt) nt4_p32_retire";assert after0 in source
    source=source.replace(after0,"+'p41_after(p41_cycles); if (!cpu_state.abrt) nt4_p32_retire")
    scope=dict(base.__dict__,OUT=dest,HEADER=header);exec(compile(source,'<v41 before/after opcode accounting>','exec'),scope);scope['main']()
    emit('observer-contract.json',dict(exe_sha256=sha(dest/'86Box.exe'),exclusive_metric='sum of cycles debited inside observed opcode dispatch; includes opcode prefetch/bus costs charged there, excludes outer-loop fetch/interrupt/exception accounting',inclusive_metric='model TSC between attested checkpoints',not_host_wall_time=True,post_dispatch_pc_and_abort_recorded=True,unreadable_is_unknown=True,reference_read_closure=False,calibration_required=True))

if __name__=='__main__':main()
