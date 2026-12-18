"""Use the actual CD payloads in an offline disposable installed-system clone."""
from pathlib import Path
import io,json,shutil,sys,struct
from make_fast_cas_iso import ROOT,WORK,PAYLOAD,FAST,sha,unpack,unlocked,digest,pycdlib
from inspect_installed_boot import FAT16
import prepare_cas_lab as prep


def main():
    folder=WORK/'installed-payload';(folder/'user').mkdir(parents=True,exist_ok=True)
    iso=ROOT.parent/'Windows NT 4.0 - 386 v21 fast CAS experimental.iso'
    cd=pycdlib.PyCdlib();cd.open(str(iso))
    def get(path):
        stream=io.BytesIO();cd.get_file_from_iso_fp(stream,iso_path=path);return unpack(stream.getvalue(),'/installed-test'+path)
    kernel=get('/I386/NTOSKRNL.EXE');user=get('/I386/UNIPROC/KERNEL32.DL_')
    root_user=unlocked(get('/I386/KERNEL32.DL_'));assert user==root_user
    # Check the alternate root-and-smash-locks graphics copy route in a real guest.
    graphics=unlocked(get('/I386/WIN32K.SY_'))
    logon=get('/I386/WINLOGON.EX_');cd.close()
    (folder/'ntoskrnl.exe').write_bytes(kernel);(folder/'user/kernel32.dll').write_bytes(user)
    (folder/'user/winlogon.exe').write_bytes(logon)
    baseline=FAT16(ROOT/'vm/original-386/disk-386-v19.img')
    metadata={}
    for key,name,data in [('kernel','NTOSKRNL.EXE',kernel),('user','KERNEL32.DLL',user)]:
        metadata[key]=dict(source_sha256=sha(baseline.content('/WINNT/SYSTEM32/'+name)),output_sha256=sha(data))
    logon_meta=dict(source_sha256=sha(baseline.content('/WINNT/SYSTEM32/WINLOGON.EXE')),output_sha256=sha(logon))
    assert logon_meta['source_sha256']==logon_meta['output_sha256'];baseline.close()
    (folder/'cas-study.json').write_text(json.dumps(metadata,indent=2)+'\n')
    (folder/'benchmark.json').write_text(json.dumps(logon_meta,indent=2)+'\n')
    prep.OUT=folder;sys.argv=[sys.argv[0],'iso-v21-installed386'];prep.main(baseline_config='86box-v19.cfg')
    path=ROOT/'vm/iso-v21-installed386/disk-cas-lab.img';fs=FAT16(path)
    guest='/WINNT/SYSTEM32/WIN32K.SYS';entry=fs.files[guest];old=fs.content(guest);cap=fs.spc*fs.bps
    assert old==(PAYLOAD/'win32k.sys').read_bytes() and len(old)==len(graphics)
    clusters=fs.clusters(entry['cluster']);starts=[fs.dataat+(c-2)*cap for c in clusters];fs.close()
    padded=graphics.ljust(len(clusters)*cap,b'\0')
    with path.open('r+b') as stream:
        for n,at in enumerate(starts):stream.seek(at);stream.write(padded[n*cap:(n+1)*cap])
    fs=FAT16(path);assert fs.content(guest)==graphics;fs.close()
    result=dict(iso_sha256=digest(iso),kernel_sha256=sha(kernel),kernel32_sha256=sha(user),
        win32k_sha256=sha(graphics),production_winlogon_sha256=sha(logon),
        root_kernel32_smash_equals_uniproc=True,win32k_tested_copy_route='Root MP file converted by NT4 smash-locks rules',
        vm=str(path.parent),test_disk_sha256=digest(path),active_vm_unchanged=True,
        limits='Boots an existing installation with verified CD payloads, not a full fresh installation.')
    (WORK/'installed-test-preparation.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2),flush=True)


if __name__=='__main__':main()
