"""Keep original 80386 timing, emulator costs and measured whole windows distinct."""
from v47_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import re

def main():
    source=ROOT.parent/'86box-eisa-master-local/source/src/cpu/x86_ops_mul.h';text=source.read_text()
    extracted=[]
    for name in ['opIMUL_l_il_a32','opIMUL_l_ib_a32','opIMUL_l_l_a32']:
        body=text[text.index(name+'('):];body=body[:body.index('\n}\n')+3]
        clocks=re.findall(r'CLOCK_CYCLES\(([^;]+)\)',body)
        extracted.append(dict(function=name,clock_macros=clocks,operand_dependent_cycle_loop_present=False,source_excerpt_sha256=hashlib.sha256(body.encode()).hexdigest()))
    constants=sorted({r.get('multiplier')for r in read(V45/'multiply-catalog.json')['rows']if r.get('multiplier')is not None and abs(r['multiplier'])<4096})
    rows=[]
    for k in constants:
        # Intel's early-out equation is kept as a standalone estimate. Negative
        # and register-dependent cases retain the documented interval rather
        # than assuming an undocumented microcode bit-selection rule.
        clocks=max((k-1).bit_length(),3)+6 if k>0 else 9 if k==0 else None
        rows.append(dict(constant=k,manual_register_immediate_estimate=clocks,manual_interval=[9,38],
            signed_negative_exact_estimate_certified=False if k<0 else None,emulator_imm8_macro=20,emulator_imm32_macro=25,
            costs_exclude_dependencies_fetch_wait_states_and_suffix=True))
    emit('Am386-cost-model.json',dict(manual_source='https://www.scs.stanford.edu/05au-cs240c/lab/i386/IMUL.htm',
        manual_early_out=True,source_code=str(source),source_sha256=sha(source),implementation=extracted,constants=rows,
        register_operand_requires_runtime_distribution=True,whole_window_PIT_is_emulator_measurement=True,
        manual_estimates_not_added_to_PIT_measurements=True,NT4_function_or_real_Am386_speedup_inferred=False,
        CPU_specific_selection_requires_matching_image_contract_and_actual_clock=True))
    print('Manual early-out and fixed emulator IMUL macros separated',flush=True)

if __name__=='__main__':main()
