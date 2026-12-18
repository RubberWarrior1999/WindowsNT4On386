"""Refresh existing test-clone files in their owned FAT chains, offline only."""
from pathlib import Path
import hashlib,json,struct,sys,math
from inspect_installed_boot import FAT16
from prepare_static_vm_v14 import digest,merged
ROOT=Path(__file__).resolve().parent

def main():
    vmname=sys.argv[1];names=sys.argv[2:];payload_root=ROOT/'kernel-386-v14'
    variants=[n.split('=',1)[1] for n in names if n.startswith('--variant=')]
    names=[n for n in names if not n.startswith('--variant=')]
    if variants:
        assert len(variants)==1 and variants[0] in ['original-direct','original-windows','original-kernel-sites','original-graphics','original-all-native']
        payload_root=payload_root/'diagnostics'/variants[0]
    assert vmname in ['static-v14-386','static-v14-native486'] and names
    target=ROOT/'vm'/vmname/'disk-386-v14.img'
    original=ROOT/'vm/original-386/disk-386-v13.img';original_hash=digest(original)
    fs=FAT16(target);capacity=fs.spc*fs.bps;changes=[];entries=[];owned=set();newfat=bytearray(fs.fat);fat_entries=set()
    for name in names:
        assert Path(name).name==name
        suffix='.user.json' if (payload_root/(name+'.user.json')).exists() else '.static.json'
        metadata=json.loads((payload_root/(name+suffix)).read_text())
        payload=(payload_root/name).read_bytes();guest=metadata['guest_path']
        assert hashlib.sha256(payload).hexdigest()==metadata['output_sha256']
        entry=fs.files[guest];old=fs.content(guest);chain=fs.clusters(entry['cluster'])
        assert 0<len(payload)<=len(chain)*capacity and not owned.intersection(chain)
        owned.update(chain);needed=math.ceil(len(payload)/capacity);freed=chain[needed:];chain=chain[:needed]
        if freed:
            struct.pack_into('<H',newfat,chain[-1]*2,0xffff);fat_entries.add(chain[-1])
            for c in freed:struct.pack_into('<H',newfat,c*2,0);fat_entries.add(c)
        padded=payload.ljust(len(chain)*capacity,b'\0')
        for index,c in enumerate(chain):changes.append((fs.dataat+(c-2)*capacity,padded[index*capacity:(index+1)*capacity]))
        changes.append((entry['dir_offset']+28,struct.pack('<I',len(payload))))
        entries.append({'guest_path':guest,'old_sha256':hashlib.sha256(old).hexdigest(),
                        'new_sha256':metadata['output_sha256'],'old_size':len(old),'new_size':len(payload),'freed_clusters':freed})
    for guest,entry in fs.files.items():
        if guest not in {e['guest_path'] for e in entries}:assert not owned.intersection(fs.clusters(entry['cluster']))
    for index in range(fs.nf):
        fatat=fs.base+(fs.res+index*fs.spf)*fs.bps;assert fs.read(fatat,len(fs.fat))==fs.fat
        for c in fat_entries:changes.append((fatat+c*2,bytes(newfat[c*2:c*2+2])))
    fs.close()
    # Fingerprint every byte outside the target chains and size fields.
    ranges=merged([(at,at+len(payload)) for at,payload in changes])
    def untouched():
        h=hashlib.sha256();position=0
        with target.open('rb') as stream:
            for start,end in ranges+[(target.stat().st_size,target.stat().st_size)]:
                stream.seek(position);left=start-position
                while left:
                    chunk=stream.read(min(left,1<<20));assert chunk;h.update(chunk);left-=len(chunk)
                position=end
        return h.hexdigest()
    before=untouched()
    with target.open('r+b') as stream:
        for at,payload in changes:stream.seek(at);assert stream.write(payload)==len(payload)
        stream.flush()
    check=FAT16(target)
    for name,e in zip(names,entries):assert check.content(e['guest_path'])==(payload_root/name).read_bytes()
    assert check.fat==newfat
    for index in range(check.nf):assert check.read(check.base+(check.res+index*check.spf)*check.bps,len(newfat))==newfat
    check.close();assert untouched()==before and digest(original)==original_hash
    report={'vm':vmname,'files':entries,'unrelated_bytes_unchanged':True,'fat_copies_verified':True,'definitive_v13_unchanged':True}
    suffix=hashlib.sha256(json.dumps(entries).encode()).hexdigest()[:12]
    (ROOT/'reports'/('v14-update-'+vmname+'-'+suffix+'.json')).write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2),flush=True)
if __name__=='__main__':main()
