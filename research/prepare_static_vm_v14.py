"""Create an isolated v14 boot-test clone without changing the definitive VM."""
from pathlib import Path
import sys,json,hashlib,struct,math,shutil,uuid
from inspect_installed_boot import FAT16
ROOT=Path(__file__).resolve().parent;ORIGINAL=ROOT/'vm/original-386';VM=ROOT/'vm/static-v14-386';OUT=ROOT/'kernel-386-v14'
def digest(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def merged(ranges):
    result=[]
    for a,b in sorted(ranges):
        if result and a<=result[-1][1]:result[-1]=(result[-1][0],max(result[-1][1],b))
        else:result.append((a,b))
    return result
def main():
    assert not VM.exists(),'Test VM already exists; inspect it instead of overwriting'
    payloads=[]
    for metadata in sorted(OUT.glob('*.static.json')):
        m=json.loads(metadata.read_text())
        if m['guest_path']:payloads.append((m,OUT/m['name']))
    for metadata in sorted((OUT/'user').glob('*.user.json')):
        m=json.loads(metadata.read_text());payloads.append((m,OUT/'user'/m['name']))
    source=ORIGINAL/'disk-386-v13.img';fs=FAT16(source);clbytes=fs.spc*fs.bps;newfat=bytearray(fs.fat)
    bpb=fs.read(fs.base,512);sectors=struct.unpack_from('<H',bpb,19)[0] or struct.unpack_from('<I',bpb,32)[0]
    maxcluster=(fs.base+sectors*fs.bps-fs.dataat)//clbytes+1
    free=[c for c in range(2,min(maxcluster+1,len(fs.fat)//2)) if struct.unpack_from('<H',fs.fat,c*2)[0]==0]
    changes=[];plans=[];fat_entries=set();owned=set()
    for m,path in payloads:
        guest=m['guest_path'];entry=fs.files[guest];old=fs.content(guest);payload=path.read_bytes()
        assert hashlib.sha256(old).hexdigest()==m['source_sha256'],guest
        assert hashlib.sha256(payload).hexdigest()==m['output_sha256']
        chain=fs.clusters(entry['cluster']);assert not owned.intersection(chain);owned.update(chain)
        needed=max(0,math.ceil(len(payload)/clbytes)-len(chain));extra=free[:needed];free=free[needed:];assert len(extra)==needed
        if extra:
            for a,b in zip([chain[-1]]+extra,extra+[0xffff]):struct.pack_into('<H',newfat,2*a,b);fat_entries.add(a)
        chain=chain+extra
        padded=payload.ljust(len(chain)*clbytes,b'\0')
        for index,c in enumerate(chain):changes.append((fs.dataat+(c-2)*clbytes,padded[index*clbytes:(index+1)*clbytes]))
        changes.append((entry['dir_offset']+28,struct.pack('<I',len(payload))))
        plans.append({'guest_path':guest,'old_sha256':hashlib.sha256(old).hexdigest(),'new_sha256':m['output_sha256'],
                      'old_size':len(old),'new_size':len(payload),'added_clusters':extra})
    # Prove the old target clusters belong to no other file before writing.
    paths={m['guest_path'] for m,_ in payloads}
    for guest,e in fs.files.items():
        if guest not in paths:assert not owned.intersection(fs.clusters(e['cluster']))
    for index in range(fs.nf):
        fatat=fs.base+(fs.res+index*fs.spf)*fs.bps
        assert fs.read(fatat,len(fs.fat))==fs.fat
        for c in fat_entries:changes.append((fatat+c*2,bytes(newfat[c*2:c*2+2])))
    fs.close();source_hash=digest(source);VM.mkdir(parents=True)
    target=VM/'disk-386-v14.img';shutil.copyfile(source,target)
    with target.open('r+b') as f:
        for at,payload in changes:f.seek(at);assert f.write(payload)==len(payload)
        f.flush()
    check=FAT16(target)
    for m,path in payloads:assert check.content(m['guest_path'])==path.read_bytes()
    assert check.fat==newfat;check.close()
    ranges=merged([(at,at+len(payload)) for at,payload in changes]);position=0
    with source.open('rb') as a,target.open('rb') as b:
        for start,end in ranges+[(source.stat().st_size,source.stat().st_size)]:
            a.seek(position);b.seek(position);left=start-position
            while left:
                n=min(left,1<<20);assert a.read(n)==b.read(n);left-=n
            position=end
    assert digest(source)==source_hash
    shutil.copyfile(ORIGINAL/'boot-cd-classic.img',VM/'boot-cd-classic.img')
    # Test-only: omit the original 30-second loader menu delay, without
    # touching the definitive auxiliary disk or changing its file allocation.
    boot=FAT16(VM/'boot-cd-classic.img');entry=boot.files['/BOOT.INI'];old=boot.content('/BOOT.INI')
    new=old.replace(b'timeout=30',b'timeout=0 ');assert len(old)==len(new)
    starts=[boot.dataat+(c-2)*boot.spc*boot.bps for c in boot.clusters(entry['cluster'])];capacity=boot.spc*boot.bps;boot.close()
    with (VM/'boot-cd-classic.img').open('r+b') as stream:
        for index,at in enumerate(starts):
            chunk=new[index*capacity:(index+1)*capacity]
            if chunk:stream.seek(at);stream.write(chunk)
    (VM/'nvr').mkdir();shutil.copyfile(ORIGINAL/'nvr/asus386.nvr',VM/'nvr/asus386.nvr')
    config=(ORIGINAL/'86box.cfg').read_text(encoding='utf-8-sig')
    config=config.replace('hdd_02_fn = disk-386-v13.img','hdd_02_fn = disk-386-v14.img')
    config='\n'.join(line for line in config.splitlines() if not line.startswith('cdrom_01_image_'))+'\n'
    config=config.replace('cdrom_01_parameters = 0, atapi','cdrom_01_parameters = 0, atapi')
    import re
    config=re.sub(r'(?m)^uuid = .+$','uuid = '+str(uuid.uuid4()),config)
    (VM/'86box.cfg').write_text(config,encoding='utf-8')
    report={'source':str(source),'source_sha256':source_hash,'test_disk':str(target),'test_disk_sha256':digest(target),
            'files':plans,'all_unrelated_bytes_unchanged':True,'fat_copies_verified':True,
            'definitive_vm_configuration_unchanged':True,'boot_tested':False}
    label='kernel-v14-prepared.json' if VM.name=='static-v14-386' else 'kernel-v14-prepared-'+VM.name+'.json'
    (ROOT/'reports'/label).write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2),flush=True)
if __name__=='__main__':
    if len(sys.argv)>1:
        assert sys.argv[1].replace('-','').isalnum();VM=ROOT/'vm'/sys.argv[1]
    main()
