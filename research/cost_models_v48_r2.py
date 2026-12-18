from v48_common import *
import re,math

def main():
    base=ROOT.parent/'86box-eisa-master-local/source/src';paths=['cpu/x86_ops_mul.h','codegen/codegen_ops_arith.c','cpu/codegen_timing_486.c','cpu/cpu.c']
    sources=[]
    for name in paths:
        p=base/name;sources.append(dict(path=str(p),sha256=sha(p)))
        put(OUT/'cost-source'/name,p.read_bytes())
    interp=(base/paths[0]).read_text();functions=[]
    for fn in ['opIMUL_w_ib_a32','opIMUL_l_ib_a32','opIMUL_l_il_a32','opIMUL_l_l_a32']:
        start=interp.index(fn+'(');end=interp.find('\nstatic int',start)
        body=interp[start:end if end!=-1 else None];clocks=re.findall(r'CLOCK_CYCLES\(([^)]+)\)',body)
        functions.append(dict(function=fn,clock_macros=clocks,clock_source_lines=[line.strip()for line in body.splitlines()if 'CLOCK_CYCLES('in line],operand_dependent_guest_cycles=False))
    values=[0,1,3,7,8,127,128,255,256,0x10000,0x55555555,0x7fffffff,0x80000000,0xffffffff]
    samples=[dict(bits=hex(v),signed=v if v<0x80000000 else v-0x100000000,positive_manual_formula=9 if not v else max((v-1).bit_length(),3)+6 if v<0x80000000 else None,negative_formula_certified=False)for v in values]
    emit('IMUL-cost-models-r2.json',dict(sources=sources,interpreter=functions,
        manual=dict(url='https://www.scs.stanford.edu/05au-cs240c/lab/i386/IMUL.htm',early_out=True,register_immediate8_range=[9,14],register_immediate32_range=[9,38],memory_additional_clocks=3,positive_formula_examples=samples,optimizing_multiplier_must_be_identified_per_encoding=True,source_operand_histogram_not_automatically_cycle_histogram=True),
        dynarec=dict(local_source_emits_multiply_uops=True,fallback_possible=True,backend_compile_configuration_bound=False,timing_table_values=dict(imm8_16=17,imm8_32=20,imm32=25,reg_reg32=30),table_operand_independent=True,compiled_guest_cycles_not_host_IMUL_latency=True,Am386_reference_uses_accurate_interpreter=True,not_a_dynarec_Am386_measurement=True),
        PIT=dict(parent_analysis='performance-v47/multiply-PIT-analysis.json',new_operand_tracing_not_timing_reference=True,no_new_dynamic_operand_PIT_experiment=True),
        hardware=dict(experimental_evidence=False,Am386_physical_speedup=None),
        robustness=dict(rule='Require full endpoint/exception contract and candidate upper cost below each applicable original lower cost; otherwise retain model-specific ranking.',all_model_speedup_certificates=0,known_v44_GDI16D32_counted_new=False)))
    print('Separate IMUL cost models saved; zero physical-hardware claims')
if __name__=='__main__':main()
