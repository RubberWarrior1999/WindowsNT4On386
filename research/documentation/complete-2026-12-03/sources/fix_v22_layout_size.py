"""Correct HALNCR's x86-only size metadata; keep all tested PE bytes unchanged."""
from make_atomic_v22_iso import *


def main():
    path=DEST.resolve();assert path.parent==ROOT.parent.resolve()
    m=json.loads((WORK/'build.json').read_text());before=iso.digest(path);assert before==m['output_sha256']
    cd=iso.pycdlib.PyCdlib();cd.open(str(path));old=iso.extract(cd,'/I386/LAYOUT.INF')
    rec=cd.get_record(iso_path='/I386/LAYOUT.INF');offset=rec.extent_location()*2048
    assert iso.extract(cd,'/I386/LAYOUT.INF','joliet_path')==old
    values={row['path']:iso.sha(iso.unpack(iso.extract(cd,row['path']),'/size-fix'+row['path'])) for row in m['patches'] if row['path']!='/I386/LAYOUT.INF'}
    cd.close();size=(OUT/'halncr.dll').stat().st_size
    text,n=re.subn(r'(?mi)^(halncr\.dll\s*=\s*1,,)(\d+)',lambda x:x[1]+str(size),old.decode('latin1'))
    assert n==1;new=text.encode('latin1');assert len(old)==len(new) and old!=new
    (WORK/'LAYOUT.pre-x86-size-fix.INF').write_bytes(old)
    with path.open('r+b') as f:
        f.seek(offset);assert f.read(len(old))==old;f.seek(offset);f.write(new)
    try:
        cd=iso.pycdlib.PyCdlib();cd.open(str(path))
        assert iso.extract(cd,'/I386/LAYOUT.INF')==iso.extract(cd,'/I386/LAYOUT.INF','joliet_path')==new
        for p,h in values.items():assert iso.sha(iso.unpack(iso.extract(cd,p),'/size-fix-verify'+p))==h
        cd.close()
    except BaseException:
        with path.open('r+b') as f:f.seek(offset);f.write(old)
        raise
    (WORK/'LAYOUT.INF').write_bytes(new)
    row=next(x for x in m['patches'] if x['path']=='/I386/LAYOUT.INF')
    row.update(expanded_sha256=iso.sha(new),stored_sha256=iso.sha(new))
    m['layout_size_updates'].append(dict(name='halncr.dll',old_size=78336,new_size=size,section='SourceDisksFiles.x86'))
    m['output_sha256']=iso.digest(path)
    m['metadata_finalization']=dict(prior_test_iso_sha256=before,final_sha256=m['output_sha256'],
        only_layout_size_changed=True,all_tested_PE_payloads_byte_identical=True,
        layout_extent_offset=offset,changed_bytes=sum(a!=b for a,b in zip(old,new)))
    (WORK/'build.json').write_text(json.dumps(m,indent=2)+'\n')
    DEST.with_suffix('.iso.sha256').write_text(m['output_sha256']+'  '+DEST.name+'\n')
    print(m['metadata_finalization'],flush=True)


if __name__=='__main__':main()
