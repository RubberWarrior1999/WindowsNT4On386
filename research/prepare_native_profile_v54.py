from v54_common import *
from build_guest_v54 import build

def main():
    audit=read(ROOT/'performance-v53/DDRAW-local-expansion-audit.json')
    rows=[r for r in audit['rows'] if r['status']=='LOCAL_ARITHMETIC_PROVED'];assert len(rows)==16
    register=['eax','ecx','edx','ebx','esp','ebp','esi','edi']
    entries=[]
    for r in rows:
        raw=bytes.fromhex(r['old'])[:3]
        entries.append('{'+','.join([hex(r['RVA']),str(register.index(r['register'])),hex(int.from_bytes(raw,'little'))])+'}')
    header='#define NSITES54 16\nstatic const DWORD sites54[NSITES54][3]={\n'+',\n'.join(entries)+'\n};\n'
    put(ROOT/'DDRAW_sites_v54.h',header.encode())
    source=ROOT/'DDRAW_native_profile_v54.c'
    emit('native-profile-build.json',build(source,OUT/'native-profile-lab-r1'))
    emit('native-profile-predeclared.json',dict(source_sha256=sha(source),header_sha256=sha(ROOT/'DDRAW_sites_v54.h'),
        obligation='Native surface API ownership/lifetime and measured execution frequency of the existing 16 local windows',
        current_candidates=[0x1b14a,0x1b17c],additional_candidates_limit=3,
        phases=['startup','down-right overlap','up-left overlap','horizontal overlap','vertical overlap','source key','destination key','both keys','color fill','reserved conversion','GDI presentation','documented unlock error'],
        dimensions=[[17,13],[41,17],[65,21],[97,49]],
        full_payload_and_padding_oracles=True,raw_frame_capture_limit=655360,
        counters='12 phases × 16 sites; breakpoint entry plus retired original IMUL validated by single-step',
        per_hit_traces=False,frequency_not_timing=True,no_new_instruction_equivalence_proofs=True,
        native_pixel_pointer_access_only_between_Lock_and_Unlock=True,
        no_native_buffer_protection_changes=True,no_lost_surface_simulated=True,
        child_code_instrumentation_only=True,no_system_optimization_integrated=True,
        documentation=['https://learn.microsoft.com/en-us/previous-versions/ms785091(v=vs.85)',
            'https://learn.microsoft.com/en-us/previous-versions/ms785098(v=vs.85)',
            'https://learn.microsoft.com/en-us/previous-versions/ms785070(v=vs.85)']))
    print('Native lifetime/frequency diagnostic built; no optimized system image installed',flush=True)

if __name__=='__main__':main()
