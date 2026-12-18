"""Boot the supplied medium's DOS setup in a private VM, without NT4 inspection."""
from v45_common import *
from RF_matrix_v45 import setup
from inspect_installed_boot import FAT16

def main():
    folder=OUT/'win95';vm=folder/'vm';exe=OUT/'RF-twins/unobserved.exe';(folder/'reports').mkdir(exist_ok=True)
    for key in ['NT4_PROFILE_V32_CFG','NT4_UD43_OUTPUT','NT4_UD43_PHASE']:os.environ.pop(key,None)
    def summary(data):
        result=dict(processes=[],bugcheck=['0x0'],guest_OS='Windows95 setup, no NT4 structure reader used',BIOS_video_mode=data[0x449],boot_signature=hex(struct.unpack_from('<H',data,0x472)[0]))
        try:
            fs=FAT16(vm/'windows95.img')
            try:
                names=list(fs.files);result['files_observed']=len(names);result['Windows_directory_observed']=any(p.startswith('/WINDOWS/')for p in names);result['Win_com_observed']='/WINDOWS/WIN.COM'in names
                logs=[]
                for path in ['/CDBOOT.LOG','/SETUPLOG.TXT','/SETUPLOG.OLD','/WINDOWS/SETUPLOG.TXT']:
                    if path in fs.files:
                        raw=fs.content(path);logs.append(dict(path=path,size=len(raw),last_lines=raw.decode('cp437',errors='replace').splitlines()[-6:]))
                result['setup_logs']=logs
            finally:fs.close()
        except (ValueError,AssertionError,struct.error)as error:result['filesystem_state']='UNKNOWN: '+str(error)
        return result
    launch=setup(exe,folder,vm);sys.argv=[sys.argv[0],'setup-r3','1200'];launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=30,post_logon_seconds=1200,cpu_label='Am386-40-Windows95-supplied-OEM')
    result=read(folder/'reports/setup-r3/result.json');emit('win95/setup-observation-r3.json',dict(report=str(folder/'reports/setup-r3/result.json'),actual_CPU=result.get('effective_cpu_model'),Windows_directory_observed=result.get('Windows_directory_observed'),installation_certified=False,desktop_certified=False,source_ISO_unchanged=True,comparative_benchmark_completed=False))

if __name__=='__main__':main()
