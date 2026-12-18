"""Install reviewed user images into isolated FAT16 clones, never the active disk."""
from pathlib import Path
import sys,json,hashlib,struct,math,shutil,re,uuid
from inspect_installed_boot import FAT16
from prepare_static_vm_v14 import digest,merged
from promote_static_v14 import exclusive
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v17';ACTIVE=ROOT/'vm/original-386'
def main():
    name=sys.argv[1];assert name in ['static-v17-386','static-v17-native486']
    vm=ROOT/'vm'/name;assert not vm.exists()
    source=ACTIVE/'disk-386-v16.img';exclusive(source);before=digest(source)
    assert before==json.loads((ROOT/'reports/kernel-386-v16-installed.json').read_text())['active_disk_sha256']
    fs=FAT16(source);capacity=fs.spc*fs.bps;fat=bytearray(fs.fat);owned=set();changes=[];entries=[];fat_entries=set()
    free=[c for c in range(2,len(fat)//2) if struct.unpack_from('<H',fat,c*2)[0]==0]
    payloads=[]
    for path in sorted((OUT/'user').glob('*.increment.json')):
        m=json.loads(path.read_text())
        for guest in m['guest_paths']:payloads.append((m,guest,(OUT/'user'/m['name']).read_bytes()))
    for m,guest,payload in payloads:
        old=fs.content(guest);assert hashlib.sha256(old).hexdigest()==m['source_sha256']
        assert hashlib.sha256(payload).hexdigest()==m['output_sha256']
        entry=fs.files[guest];chain=fs.clusters(entry['cluster']);assert not owned.intersection(chain);owned.update(chain)
        needed=math.ceil(len(payload)/capacity);extra=[];freed=[]
        if needed>len(chain):
            extra=free[:needed-len(chain)];free=free[len(extra):];assert len(extra)==needed-len(chain)
            for a,b in zip([chain[-1]]+extra,extra+[0xffff]):struct.pack_into('<H',fat,a*2,b);fat_entries.add(a)
            chain+=extra
        elif needed<len(chain):
            freed=chain[needed:];chain=chain[:needed];struct.pack_into('<H',fat,chain[-1]*2,0xffff);fat_entries.add(chain[-1])
            for c in freed:struct.pack_into('<H',fat,c*2,0);fat_entries.add(c)
        padded=payload.ljust(len(chain)*capacity,b'\0')
        changes.extend((fs.dataat+(c-2)*capacity,padded[i*capacity:(i+1)*capacity]) for i,c in enumerate(chain))
        changes.append((entry['dir_offset']+28,struct.pack('<I',len(payload))))
        entries.append({'guest_path':guest,'source_sha256':m['source_sha256'],'output_sha256':m['output_sha256'],
                        'source_size':len(old),'output_size':len(payload),'added_clusters':extra,'freed_clusters':freed})
    paths={g for _,g,_ in payloads}
    for guest,e in fs.files.items():
        if guest not in paths:assert not owned.intersection(fs.clusters(e['cluster']))
    for index in range(fs.nf):
        at=fs.base+(fs.res+index*fs.spf)*fs.bps;assert fs.read(at,len(fat))==fs.fat
        changes.extend((at+c*2,bytes(fat[c*2:c*2+2])) for c in fat_entries)
    fs.close();assert len(entries)==json.loads((OUT/'build-report.json').read_text())['increment_module_paths']
    vm.mkdir();target=vm/'disk-386-v17.img';shutil.copyfile(source,target)
    with target.open('r+b') as f:
        for at,data in changes:f.seek(at);assert f.write(data)==len(data)
        f.flush()
    check=FAT16(target)
    for m,g,b in payloads:assert check.content(g)==b
    for index in range(check.nf):assert check.read(check.base+(check.res+index*check.spf)*check.bps,len(fat))==fat
    check.close();position=0
    with source.open('rb') as a,target.open('rb') as b:
        for start,end in merged([(at,at+len(data)) for at,data in changes])+[(source.stat().st_size,source.stat().st_size)]:
            a.seek(position);b.seek(position);left=start-position
            while left:
                k=min(left,1<<20);assert a.read(k)==b.read(k);left-=k
            position=end
    assert digest(source)==before
    shutil.copyfile(ACTIVE/'boot-cd-classic.img',vm/'boot-cd-classic.img')
    boot=FAT16(vm/'boot-cd-classic.img');old=boot.content('/BOOT.INI');new=old.replace(b'timeout=30',b'timeout=0 ')
    assert len(old)==len(new);chain=boot.clusters(boot.files['/BOOT.INI']['cluster']);assert len(chain)==1
    at=boot.dataat+(chain[0]-2)*boot.spc*boot.bps;boot.close()
    with (vm/'boot-cd-classic.img').open('r+b') as f:f.seek(at);f.write(new)
    (vm/'nvr').mkdir();shutil.copyfile(ACTIVE/'nvr/asus386.nvr',vm/'nvr/asus386.nvr')
    cfg=(ACTIVE/'86box.cfg').read_text(encoding='utf-8-sig');assert 'hdd_02_fn = disk-386-v16.img' in cfg
    cfg=cfg.replace('hdd_02_fn = disk-386-v16.img','hdd_02_fn = disk-386-v17.img')
    cfg=re.sub(r'(?m)^uuid = .+$','uuid = '+str(uuid.uuid4()),cfg);(vm/'86box.cfg').write_text(cfg,encoding='utf-8')
    result={'source_disk':str(source),'source_sha256':before,'test_disk':str(target),'test_disk_sha256':digest(target),
            'files':entries,'active_v16_unchanged':True,'unrelated_bytes_unchanged':True,'both_fats_verified':True}
    (ROOT/'reports'/('kernel-386-v17-prepared-'+name+'.json')).write_text(json.dumps(result,indent=2)+'\n')
    print(name,len(entries),'files installed in isolated clone',result['test_disk_sha256'])
if __name__=='__main__':main()
