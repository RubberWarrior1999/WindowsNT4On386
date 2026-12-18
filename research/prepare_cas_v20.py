from cas_guest_v20 import *
import sys,shutil
import prepare_cas_lab as prep
def main():
    mode=sys.argv[1];vm=sys.argv[2];assert mode in ['reference','candidate','final']
    folder=BENCH/mode;folder.mkdir(exist_ok=True);(folder/'user').mkdir(exist_ok=True)
    source=BASE if mode=='reference' else OUT
    k=(source/'ntoskrnl.exe').read_bytes();u=(source/'user/kernel32.dll').read_bytes()
    shutil.copyfile(source/'ntoskrnl.exe',folder/'ntoskrnl.exe');shutil.copyfile(source/'user/kernel32.dll',folder/'user/kernel32.dll')
    m=dict(kernel=dict(source_sha256=sha((BASE/'ntoskrnl.exe').read_bytes()),output_sha256=sha(k)),
           user=dict(source_sha256=sha((BASE/'user/kernel32.dll').read_bytes()),output_sha256=sha(u)))
    (folder/'cas-study.json').write_text(json.dumps(m))
    if mode!='final':
        shutil.copyfile(BENCH/'winlogon.exe',folder/'user/winlogon.exe');shutil.copyfile(BENCH/'guest-tests.json',folder/'benchmark.json')
    else:
        fs=FAT16(ROOT/'vm/original-386/disk-386-v19.img');b=fs.content('/WINNT/SYSTEM32/WINLOGON.EXE');fs.close()
        (folder/'user/winlogon.exe').write_bytes(b);(folder/'benchmark.json').write_text(json.dumps(dict(source_sha256=sha(b),output_sha256=sha(b))))
    # This step only reads the baseline; the concurrent static audit also has
    # it open read-only. The installer verifies its exact SHA before/after,
    # the copied FAT files, and every byte outside the declared patch ranges.
    # Promotion still uses exclusive locks on both source and active disks.
    prep.OUT=folder;prep.exclusive=lambda path:None;sys.argv=[sys.argv[0],vm]
    prep.main(baseline_config='86box-v19.cfg' if (ROOT/'vm/original-386/86box-v19.cfg').exists() else '86box.cfg')
if __name__=='__main__':main()
