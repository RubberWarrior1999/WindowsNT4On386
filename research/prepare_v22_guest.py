"""Extract actual v22 CD files into named offline, disposable test clones."""
from cas_folds_v22 import *
from make_atomic_v22_iso import DEST,WORK
import make_fast_cas_iso as iso
from inspect_installed_boot import FAT16
import prepare_cas_lab as prep
import math


def replace_file(path,guest,data):
    assert path.resolve().is_relative_to((ROOT/'vm').resolve()) and path.parent.name.startswith(('iso-v22-','arith-v23-'))
    fs=FAT16(path);entry=fs.files[guest];chain=fs.clusters(entry['cluster']);cap=fs.spc*fs.bps;fat=bytearray(fs.fat)
    bpb=fs.read(fs.base,512);sectors=struct.unpack_from('<H',bpb,19)[0] or struct.unpack_from('<I',bpb,32)[0]
    maximum=(fs.base+sectors*fs.bps-fs.dataat)//cap+1
    extra=max(0,math.ceil(len(data)/cap)-len(chain));free=[n for n in range(2,min(maximum+1,len(fat)//2)) if struct.unpack_from('<H',fat,n*2)[0]==0][:extra]
    assert len(free)==extra
    if free:
        for a,b in zip([chain[-1]]+free,free+[0xffff]):struct.pack_into('<H',fat,a*2,b)
    chain+=free;changes=[];padded=data.ljust(len(chain)*cap,b'\0')
    changes.extend((fs.dataat+(c-2)*cap,padded[n*cap:(n+1)*cap]) for n,c in enumerate(chain))
    changes.append((entry['dir_offset']+28,struct.pack('<I',len(data))))
    for n in range(fs.nf):changes.append((fs.base+(fs.res+n*fs.spf)*fs.bps,bytes(fat)))
    fs.close()
    with path.open('r+b') as f:
        for at,b in changes:f.seek(at);f.write(b)
    fs=FAT16(path);assert fs.content(guest)==data;fs.close()


def main():
    kind=sys.argv[1];assert kind in ['normal386','normal486','diag386','diag486']
    folder=WORK/('payload-'+kind);(folder/'user').mkdir(parents=True,exist_ok=True);iso.WORK=WORK
    cd=iso.pycdlib.PyCdlib();cd.open(str(DEST))
    def get(path):return iso.unpack(iso.extract(cd,path),'/guest-'+kind+path)
    kernel=get('/I386/NTOSKRNL.EXE');user=get('/I386/UNIPROC/KERNEL32.DL_');logon=get('/I386/WINLOGON.EX_')
    diagnostic=kind.startswith('diag');variant='mp' if kind in ['normal486','diag386'] else 'up'
    if diagnostic:
        graphics=(OUT/'guest-lab'/('win32k-'+variant+'.sys')).read_bytes();logon=(OUT/'guest-lab/winlogon.exe').read_bytes()
    else:graphics=get('/I386/WIN32K.SY_' if variant=='mp' else '/I386/UNIPROC/WIN32K.SY_')
    if variant=='mp':graphics=iso.unlocked(graphics)
    cd.close()
    (folder/'ntoskrnl.exe').write_bytes(kernel);(folder/'user/kernel32.dll').write_bytes(user);(folder/'user/winlogon.exe').write_bytes(logon)
    fs=FAT16(ROOT/'vm/original-386/disk-386-v19.img');m={}
    for key,name,payload in [('kernel','NTOSKRNL.EXE',kernel),('user','KERNEL32.DLL',user)]:m[key]=dict(source_sha256=core.sha(fs.content('/WINNT/SYSTEM32/'+name)),output_sha256=core.sha(payload))
    lm=dict(source_sha256=core.sha(fs.content('/WINNT/SYSTEM32/WINLOGON.EXE')),output_sha256=core.sha(logon));fs.close()
    if not diagnostic:assert lm['source_sha256']==lm['output_sha256']
    (folder/'cas-study.json').write_text(json.dumps(m));(folder/'benchmark.json').write_text(json.dumps(lm))
    prep.OUT=folder;sys.argv=[sys.argv[0],'iso-v22-'+kind];prep.main(baseline_config='86box-v19.cfg')
    disk=ROOT/'vm'/('iso-v22-'+kind)/'disk-cas-lab.img';replace_file(disk,'/WINNT/SYSTEM32/WIN32K.SYS',graphics)
    report=dict(kind=kind,iso=str(DEST),iso_sha256=iso.digest(DEST),win32k_variant=variant,win32k_sha256=core.sha(graphics),
        winlogon_sha256=core.sha(logon),diagnostic_only=diagnostic,active_vm_unchanged=True,test_disk=str(disk))
    (WORK/(kind+'-prepared.json')).write_text(json.dumps(report,indent=2)+'\n');print(report,flush=True)


if __name__=='__main__':main()
