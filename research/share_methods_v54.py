from v54_common import *

def main():
    target=ROOT.parent/'retro-lab-shared-r10/DDRAW-METHODOLOGY-20261209.json'
    payload=dict(version=1,source_project='NT4 Performance R53 / continuation V54',
        intended_consumers=['Windows 9x research','Windows 2000 research'],
        source_evidence=str(OUT/'native-contract-frequency-analysis.json'),
        method=[
            'Bind the exact local image hash and active CPU/operand mode before locating constant multiplies.',
            'Prove all eight GPR and defined final arithmetic flags at a common frontier; retain undefined/intermediate-flag obligations.',
            'Require a memory-free replacement window or prove every introduced access and exception separately.',
            'Count actual retired sites under directed workloads; use phase aggregates and retain cold zero counts as workload-specific.',
            'Separate instrumentation/frequency from timing; byte-attest the original executed instruction and validate retirement.',
            'Access native surface pointers only within Lock/Unlock. Object AddRef does not extend a pixel-pointer lease.',
            'Use snapshot-based pixel and padding oracles for overlap, color keys and fill; retain unsupported HRESULTs.',
            'Fix A/A, ABBA/BAAB, loop lengths, priorities, precision gates and uncertainty rules before measuring.',
            'Distinguish instruction-window, whole-function, public-API and actual-screen presentation costs.',
            'Verify screen pixels and foreground/visibility before claiming presentation; an API success is insufficient.',
            'Admit candidates individually only after consumers, interfaces, ownership, concurrency and recovery are closed.',
            'Preserve compact verified checkpoints, failed campaigns and every outlier; do not repeat accepted certificates without a new obligation.'
        ],
        prohibited_transfers=['NT4 offsets','binaries','certificates','cycle savings','ABI or provider assumptions'],
        independent_revalidation_required_per_OS=True,
        NT4_specific_findings=dict(source_color_key_supported_in_test=True,destination_color_key_rejected=True,
            conversion_32_to_24_not_implemented_in_test=True,screen_presentation_not_verified=True),
        x87_exploration=dict(scope='NT4 732-instruction function only',static_x87_instructions=0,
            global_graphics_x87_hotspot_absence_not_inferred=True),
        no_other_project_files_or_experiments_changed=True)
    put(target,(json.dumps(payload,indent=2,ensure_ascii=False)+'\n').encode())
    emit('shared-methodology-receipt.json',dict(path=str(target),sha256=sha(target),
        explicit_user_request_section=9,offsets_or_binaries_transferred=False,
        other_threads_or_VMs_started=False))
    print('Methodology capsule saved for Windows 9x and Windows 2000; no offsets/binaries/certificates transferred',flush=True)

if __name__=='__main__':main()
