"""Clone active v14 offline and install v15 only into isolated test disks."""
from pathlib import Path
import sys,json,struct,math,hashlib,shutil,re,uuid
from inspect_installed_boot import FAT16
from prepare_static_vm_v14 import digest,merged
from promote_static_v14 import exclusive
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v15';ACTIVE=ROOT/'vm/original-386'

def main():
    name=sys.argv[1] if len(sys.argv)>1 else 'static-v15-386'
    assert name in ['static-v15-386','static-v15-native486'];vm=ROOT/'vm'/name;assert not vm.exists()
    source=ACTIVE/'disk-386-v14.img';exclusive(source);source_hash=digest(source)
    fs=FAT16(source);capacity=fs.spc*fs.bps;fat=bytearray(fs.fat);changes=[];owned=set();entries=[];fat_entries=set()
    free=[c for c in range(2,len(fat)//2) if struct.unpack_from('<H',fat,c*2)[0]==0]
    payloads=[]
    for path in sorted(OUT.glob('*.static.json')):
        m=json.loads(path.read_text())
        if m['guest_path']:payloads.append((m,OUT/m['name'],ROOT/'kernel-386-v14'/(m['name']+'.static.json')))
    for path in sorted((OUT/'user').glob('*.user.json')):
        m=json.loads(path.read_text());payloads.append((m,OUT/'user'/m['name'],ROOT/'kernel-386-v14/user'/(m['name']+'.user.json')))
    paths={m['guest_path'] for m,_,_ in payloads}
    for m,binary,oldmeta in payloads:
        old=fs.content(m['guest_path']);oldm=json.loads(oldmeta.read_text());payload=binary.read_bytes()
        assert hashlib.sha256(old).hexdigest()==oldm['output_sha256'],m['name']
        assert hashlib.sha256(payload).hexdigest()==m['output_sha256']
        if payload==old:continue
        entry=fs.files[m['guest_path']];chain=fs.clusters(entry['cluster']);assert not owned.intersection(chain);owned.update(chain)
        needed=math.ceil(len(payload)/capacity);freed=[];extra=[]
        if needed>len(chain):
            extra=free[:needed-len(chain)];free=free[len(extra):];assert len(extra)==needed-len(chain)
            for a,b in zip([chain[-1]]+extra,extra+[0xffff]):struct.pack_into('<H',fat,2*a,b);fat_entries.add(a)
            chain+=extra
        elif needed<len(chain):
            freed=chain[needed:];chain=chain[:needed];struct.pack_into('<H',fat,2*chain[-1],0xffff);fat_entries.add(chain[-1])
            for c in freed:struct.pack_into('<H',fat,2*c,0);fat_entries.add(c)
        padded=payload.ljust(len(chain)*capacity,b'\0')
        changes.extend((fs.dataat+(c-2)*capacity,padded[i*capacity:(i+1)*capacity]) for i,c in enumerate(chain))
        changes.append((entry['dir_offset']+28,struct.pack('<I',len(payload))))
        entries.append({'guest_path':m['guest_path'],'old_sha256':oldm['output_sha256'],'new_sha256':m['output_sha256'],
                        'old_size':len(old),'new_size':len(payload),'added_clusters':extra,'freed_clusters':freed})
    for path,e in fs.files.items():
        if path not in paths:assert not owned.intersection(fs.clusters(e['cluster']))
    for index in range(fs.nf):
        at=fs.base+(fs.res+index*fs.spf)*fs.bps;assert fs.read(at,len(fs.fat))==fs.fat
        changes.extend((at+c*2,bytes(fat[c*2:c*2+2])) for c in fat_entries)
    fs.close();assert len(entries)==4
    vm.mkdir();target=vm/'disk-386-v15.img';shutil.copyfile(source,target)
    with target.open('r+b') as f:
        for at,payload in changes:f.seek(at);assert f.write(payload)==len(payload)
        f.flush()
    check=FAT16(target)
    for m,binary,_ in payloads:assert check.content(m['guest_path'])==binary.read_bytes()
    for index in range(check.nf):assert check.read(check.base+(check.res+index*check.spf)*check.bps,len(fat))==fat
    for dll in ['wldap32.dll','asycfilt.dll']:assert check.content('/WINNT/SYSTEM32/'+dll.upper())==(ROOT/'kernel-386-v14/user-source'/dll).read_bytes()
    check.close();position=0
    with source.open('rb') as a,target.open('rb') as b:
        for start,end in merged([(at,at+len(payload)) for at,payload in changes])+[(source.stat().st_size,source.stat().st_size)]:
            a.seek(position);b.seek(position);left=start-position
            while left:
                size=min(left,1<<20);assert a.read(size)==b.read(size);left-=size
            position=end
    assert digest(source)==source_hash
    shutil.copyfile(ACTIVE/'boot-cd-classic.img',vm/'boot-cd-classic.img')
    boot=FAT16(vm/'boot-cd-classic.img');old=boot.content('/BOOT.INI');new=old.replace(b'timeout=30',b'timeout=0 ');assert len(new)==len(old)
    chain=boot.clusters(boot.files['/BOOT.INI']['cluster']);at=boot.dataat+(chain[0]-2)*boot.spc*boot.bps
    assert len(chain)==1 and len(new)<=boot.spc*boot.bps;boot.close()
    with (vm/'boot-cd-classic.img').open('r+b') as f:f.seek(at);f.write(new)
    (vm/'nvr').mkdir();shutil.copyfile(ACTIVE/'nvr/asus386.nvr',vm/'nvr/asus386.nvr')
    cfg=(ACTIVE/'86box.cfg').read_text(encoding='utf-8-sig');assert 'hdd_02_fn = disk-386-v14.img' in cfg
    cfg=cfg.replace('hdd_02_fn = disk-386-v14.img','hdd_02_fn = disk-386-v15.img')
    cfg=re.sub(r'(?m)^uuid = .+$','uuid = '+str(uuid.uuid4()),cfg);(vm/'86box.cfg').write_text(cfg,encoding='utf-8')
    report={'source':str(source),'source_sha256':source_hash,'test_disk':str(target),'test_disk_sha256':digest(target),
            'files':entries,'all_unrelated_bytes_unchanged':True,'both_fat_copies_verified':True,'active_v14_unchanged':True}
    (ROOT/'reports'/('kernel-386-v15-prepared-'+name+'.json')).write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2),flush=True)
if __name__=='__main__':main()
