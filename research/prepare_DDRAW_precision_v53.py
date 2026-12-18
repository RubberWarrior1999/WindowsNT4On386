"""A new precision campaign motivated by the retained failed pilot, with unchanged gates."""
from v53_common import *
from build_guest_v53 import build

def main():
    pilot=read(OUT/'DDRAW-two-boot-timing-decision.json')
    assert not pilot['saving_confirmed_under_predeclared_gate']
    source=ROOT/'DDRAW_function_timing_v53.c'
    text=source.read_text(encoding='utf-8')
    assert sha(source)==read(OUT/'DDRAW-function-timing-predeclared.json')['source_sha256']
    # Reuse accepted function/TF/recovery results. This executable measures only;
    # it does not rerun the accepted nine debugger cases and four fault cases.
    start=text.index(' for(case53=0;case53<4;case53++){')
    end=text.index(' timing53(blit);',start)
    text=text[:start]+text[end:]
    changes=[
        ('DWORD lengths[3]={64,256,1024};','DWORD lengths[2]={4096,16384};'),
        ('for(DWORD dim=0;dim<2;dim++)','for(DWORD dim=0;dim<1;dim++)'),
        ('length<3;length++','length<2;length++'),
        ('group<4;group++','group<8;group++'),
        ('DWORD row[24]={','DWORD row[25]={'),
        ('size,started,stopped,0};','size,started,stopped,(DWORD)GetThreadPriority(GetCurrentThread()),GetPriorityClass(GetCurrentProcess())};'),
        ('for(DWORD k=0;k<24;k++)T53[at+k]=row[k];','for(DWORD k=0;k<25;k++)T53[at+k]=row[k];'),
        ('T53[1]=samples53;T53[2]=errors;','T53[12]=SetThreadPriority(GetCurrentThread(),old_thread);T53[13]=SetPriorityClass(GetCurrentProcess(),old_class);if(!T53[12]||!T53[13])errors++;T53[1]=samples53;T53[2]=errors;'),
        ('S[82]-0x1b14a','S[82]-0x1b17c'),
        (' timing53(blit);',' S[82]=base53;S[85]=0;timing53(blit);'),
    ]
    for old,new in changes:
        assert text.count(old)==1,(old,text.count(old));text=text.replace(old,new)
    old=' DWORD lengths[2]={4096,16384};'
    new=''' DWORD old_class=GetPriorityClass(GetCurrentProcess());int old_thread=GetThreadPriority(GetCurrentThread());
 T53[8]=old_class;T53[9]=(DWORD)old_thread;
 T53[10]=SetPriorityClass(GetCurrentProcess(),HIGH_PRIORITY_CLASS);
 T53[11]=SetThreadPriority(GetCurrentThread(),THREAD_PRIORITY_HIGHEST);
 T53[6]=GetPriorityClass(GetCurrentProcess());T53[7]=(DWORD)GetThreadPriority(GetCurrentThread());
 if(!T53[10]||!T53[11]||T53[6]!=HIGH_PRIORITY_CLASS||T53[7]!=THREAD_PRIORITY_HIGHEST){errors++;return;}
 DWORD lengths[2]={4096,16384};'''
    assert text.count(old)==1;text=text.replace(old,new)
    old='if(!file53("C:\\\\V53DPX.BIN",P,sizeof(P)))errors++;'
    assert text.count(old)==1;text=text.replace(old,'')
    output=ROOT/'DDRAW_function_precision_v53.c';assert not output.exists()
    put(output,text.encode())
    emit('DDRAW-function-precision-build.json',build(output,OUT/'DDRAW-function-precision-lab-r1'))
    emit('DDRAW-function-precision-predeclared.json',dict(
        source_sha256=sha(output),previous_campaign_decision_sha256=sha(OUT/'DDRAW-two-boot-timing-decision.json'),
        previous_campaign_remains_failed=True,
        rationale='Pilot controls show guest scheduling noise. Increase measured block length and group count; raise only the diagnostic guest process priority. Preserve every previous result and unchanged acceptance thresholds.',
        scope='Same two-instruction candidate; inclusive owned-raster internal function loop under own-child debugger, high guest priority',
        no_public_API_or_global_speed_claim=True,
        accepted_functional_proof_reused_sha256=sha(OUT/'DDRAW-function-timing386-r1-component-analysis.json'),
        accepted_extra_TF_recovery_sha256=sha(OUT/'DDRAW-function-timing386-r1-timing-analysis.json'),
        arithmetic_proof_sha256=sha(OUT/'DDRAW-extra-1B14A-proof.json'),
        lengths=[4096,16384],dimensions=[[4,4]],groups_per_cell=8,
        pairs=['AB-original-vs-both','AA-original','AA-both'],orders=['ABBA','BAAB'],
        records_per_boot=384,primary_length=16384,independent_boots_required=2,
        warmup_calls_per_sample=16,same_function_caller_and_allocation_addresses=True,
        guest_process_priority='HIGH_PRIORITY_CLASS (128)',guest_thread_priority='THREAD_PRIORITY_HIGHEST (2)',
        host_process_priorities_unchanged=True,guest_priorities_restored_after_measurement=True,
        capture_policy='Periodic existing functional capture; not represented as quiet capture',
        acceptance=dict(median_saving_cycles_greater_than=1,bootstrap_lower95_greater_than=1,
            positive_group_fraction_at_least=.9,AA_absolute_p95_less_than_half_AB_median=True,
            errors_allowed=0,missing_records_allowed=0),
        bootstrap_draws=20000,bootstrap_seed=5302,all_outliers_retained=True,
        no_exclusive_time_subtraction=True,physical_CPU_cycles_not_claimed=True,
        system_integration=False,system_admission_not_implied=True))
    print('Independent precision campaign predeclared; failed pilot and all thresholds preserved',flush=True)

if __name__=='__main__':main()
