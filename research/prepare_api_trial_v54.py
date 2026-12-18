from v54_common import *
from build_guest_v54 import build

def main():
    source=ROOT/'DDRAW_api_trial_v54.c'
    emit('api-trial-build.json',build(source,OUT/'api-trial-lab-r1'))
    emit('api-trial-predeclared.json',dict(source_sha256=sha(source),
        obligation='First individual public-API timing for 1B14A; this is process-local COW evaluation, not system integration',
        site=0x1b14a,other_site_1B17C_original=True,system_file_unchanged=True,
        dimensions=[17,13],rectangles=dict(source=[1,1,15,11],destination=[2,2,16,12]),
        interface='Native emulation-only system-memory 24-bpp IDirectDrawSurface::Blt',
        lengths=[64,1024],groups_per_order=8,orders=['ABBA','BAAB'],pairs=['AB','AA-original','AA-candidate'],
        expected_records=384,warmup_calls=16,checks_and_Lock_Unlock_outside_timed_interval=True,
        guest_priority='HIGH/HIGHEST',primary_length=1024,
        acceptance=dict(median_saving_cycles_greater_than=1,bootstrap_lower95_greater_than=1,
            positive_group_fraction_at_least=.9,AA_absolute_p95_less_than_half_AB_median=True),
        bootstrap_draws=20000,bootstrap_seed=5401,independent_boots_required_for_confirmation=2,
        all_outliers_retained=True,frequency_instrumentation_disabled=True,
        no_native_buffer_protection_changes=True,component_768_samples_not_repeated=True,
        global_system_admission=False,system_file_integration=False))
    print('Individual 1B14A public-API COW trial prepared; no DLL replacement or admission',flush=True)

if __name__=='__main__':main()
