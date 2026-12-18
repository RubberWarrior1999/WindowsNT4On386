"""Prepare only named disposable CAS research VMs from active v19."""
from cas_syscall_lab import *
import math,re,uuid
from inspect_installed_boot import FAT16
from prepare_static_vm_v14 import digest,merged
from promote_static_v14 import exclusive
def main(baseline_config='86box.cfg'):
    name=sys.argv[1];assert name in ['arith-v23-maxperf30-r2-386','arith-v23-maxperf30-r2-486','arith-v23-maxperf30-r2-strict386','arith-v23-maxperf30-r2-strict486'] or name in ['cas-lab-386','cas-lab-native486','cas-lab2-386','cas-lab2-native486','cas-quiet-386','cas-quiet-native486','cas-reference20-486','cas-v20-386','cas-v20-native486','static-v20-386','static-v20-native486','cas-measure19-386','cas-measure20-386','cas-fast-seh386','cas-fast-seh486','cas-fast-base386','cas-fast-perf386','iso-v21-installed386','iso-v22-normal386','iso-v22-normal486','iso-v22-diag386','iso-v22-diag486','arith-v23-base386','arith-v23-base2386','arith-v23-new386','arith-v23-new486','arith-v23-v24full386','arith-v23-v24base386','arith-v23-v24full486','arith-v23-v24arith386','arith-v23-v24compact386','arith-v23-v24compact486','arith-v23-v24compact2-386','arith-v23-v24compact2-486','arith-v23-v25bool386','arith-v23-v25bool486','arith-v23-v25boolcontrol386','arith-v23-v25bool-r2-386','arith-v23-v25bool-r2-486','arith-v23-v25bool-r2-control386']
    active=ROOT/'vm/original-386';vm=ROOT/'vm'/name;assert not vm.exists()
    source=active/'disk-386-v19.img';exclusive(source);before=digest(source)
    assert before=='e40c3155e128259097a2d8e27e683364120760f0a5a887d6efcfc108cf464744'
    fs=FAT16(source);fat=bytearray(fs.fat);cap=fs.spc*fs.bps
    bpb=fs.read(fs.base,512);secs=struct.unpack_from('<H',bpb,19)[0] or struct.unpack_from('<I',bpb,32)[0]
    maxcluster=(fs.base+secs*fs.bps-fs.dataat)//cap+1
    free=[c for c in range(2,min(maxcluster+1,len(fat)//2)) if struct.unpack_from('<H',fat,c*2)[0]==0]
    plans=[];changes=[];fat_entries=set();owned=set()
    for guest,file,meta in [('/WINNT/SYSTEM32/NTOSKRNL.EXE',OUT/'ntoskrnl.exe',json.loads((OUT/'cas-study.json').read_text())['kernel']),
                            ('/WINNT/SYSTEM32/KERNEL32.DLL',OUT/'user/kernel32.dll',json.loads((OUT/'cas-study.json').read_text())['user']),
                            ('/WINNT/SYSTEM32/WINLOGON.EXE',OUT/'user/winlogon.exe',json.loads((OUT/'benchmark.json').read_text()))]:
        old=fs.content(guest);payload=file.read_bytes();assert sha(old)==meta['source_sha256'] and sha(payload)==meta['output_sha256']
        e=fs.files[guest];chain=fs.clusters(e['cluster']);assert not owned.intersection(chain);owned.update(chain)
        need=math.ceil(len(payload)/cap)
        if need>len(chain):
            extra=free[:need-len(chain)];free=free[len(extra):];assert len(extra)==need-len(chain)
            for a,b in zip([chain[-1]]+extra,extra+[0xffff]):struct.pack_into('<H',fat,a*2,b);fat_entries.add(a)
            chain+=extra
        elif need<len(chain):
            extra=chain[need:];chain=chain[:need];struct.pack_into('<H',fat,chain[-1]*2,0xffff);fat_entries.add(chain[-1])
            for c in extra:struct.pack_into('<H',fat,c*2,0);fat_entries.add(c)
        padded=payload.ljust(len(chain)*cap,b'\0')
        changes.extend((fs.dataat+(c-2)*cap,padded[i*cap:(i+1)*cap]) for i,c in enumerate(chain))
        changes.append((e['dir_offset']+28,struct.pack('<I',len(payload))))
        plans.append(dict(guest_path=guest,source_sha256=sha(old),output_sha256=sha(payload)))
    paths={x['guest_path'] for x in plans}
    for guest,e in fs.files.items():
        if guest not in paths:assert not owned.intersection(fs.clusters(e['cluster']))
    for i in range(fs.nf):
        at=fs.base+(fs.res+i*fs.spf)*fs.bps;assert fs.read(at,len(fat))==fs.fat
        changes.extend((at+c*2,bytes(fat[c*2:c*2+2])) for c in fat_entries)
    fs.close();vm.mkdir();target=vm/'disk-cas-lab.img';shutil.copyfile(source,target)
    with target.open('r+b') as f:
        for at,b in changes:f.seek(at);f.write(b)
    check=FAT16(target)
    for x in plans:assert sha(check.content(x['guest_path']))==x['output_sha256']
    assert check.fat==fat;check.close()
    position=0
    with source.open('rb') as a,target.open('rb') as b:
        for start,end in merged([(at,at+len(data)) for at,data in changes])+[(source.stat().st_size,source.stat().st_size)]:
            a.seek(position);b.seek(position);left=start-position
            while left:
                n=min(left,1<<20);assert a.read(n)==b.read(n);left-=n
            position=end
    assert digest(source)==before
    bootpath=vm/'boot-cd-classic.img';shutil.copyfile(active/'boot-cd-classic.img',bootpath)
    boot=FAT16(bootpath);old=boot.content('/BOOT.INI');new=old.replace(b'timeout=30',b'timeout=0 ');assert len(old)==len(new)
    c=boot.clusters(boot.files['/BOOT.INI']['cluster']);assert len(c)==1;at=boot.dataat+(c[0]-2)*boot.spc*boot.bps;boot.close()
    with bootpath.open('r+b') as f:f.seek(at);f.write(new)
    (vm/'nvr').mkdir();shutil.copyfile(active/'nvr/asus386.nvr',vm/'nvr/asus386.nvr')
    cfg=(active/baseline_config).read_text(encoding='utf-8-sig');assert 'hdd_02_fn = disk-386-v19.img' in cfg
    cfg=cfg.replace('hdd_02_fn = disk-386-v19.img','hdd_02_fn = disk-cas-lab.img')
    cfg=re.sub(r'(?m)^uuid = .+$','uuid = '+str(uuid.uuid4()),cfg);(vm/'86box.cfg').write_text(cfg,encoding='utf-8')
    report=dict(vm=str(vm),source_sha256=before,test_disk_sha256=digest(target),files=plans,unrelated_disk_bytes_unchanged=True,active_v19_unchanged=True)
    (OUT/(name+'-prepared.json')).write_text(json.dumps(report,indent=2)+'\n');print(name,'isolated clone ready')
if __name__=='__main__':main()
