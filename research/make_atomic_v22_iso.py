"""Update four optional/graphics files in v21; preserve both source ISOs."""
from cas_folds_v22 import ROOT,OUT,core
from pathlib import Path
import json,io,shutil,struct,re
import make_fast_cas_iso as iso
WORK=ROOT/'reports/iso-v22'
SOURCE=ROOT.parent/'Windows NT 4.0 - 386 v21 fast CAS experimental.iso'
DEST=ROOT.parent/'Windows NT 4.0 - 386 v22 guarded BTS experimental.iso'
SOURCE_SHA='207951db1a1813017059503fa9f4628052f50722129673a35efaca4fbb754e91'


def main():
    assert not DEST.exists();assert iso.digest(SOURCE)==SOURCE_SHA
    tests=json.loads((OUT/'tests.json').read_text());assert tests['passed']
    WORK.mkdir(exist_ok=True);iso.WORK=WORK
    cd=iso.pycdlib.PyCdlib();cd.open(str(SOURCE));oldfiles=iso.inventory(cd,'iso_path')
    joliet={x.upper():x for x in iso.inventory(cd,'joliet_path')}
    replacements=[('/I386/NDISTAPI.SY_',OUT/'ndistapi.sys',OUT/'ndistapi.sys.static.json'),
        ('/I386/HALNCR.DLL',OUT/'halncr.dll',OUT/'halncr.dll.static.json'),
        ('/I386/WIN32K.SY_',OUT/'win32k-mp.sys',OUT/'win32k-mp.json'),
        ('/I386/UNIPROC/WIN32K.SY_',OUT/'win32k-up.sys',OUT/'win32k-up.json')]
    rows=[]
    for path,binary,metadata in replacements:
        m=json.loads(metadata.read_text());data=binary.read_bytes();assert iso.sha(data)==m['output_sha256']
        original=iso.extract(cd,path);expanded=iso.unpack(original,path)
        assert iso.sha(expanded)==m['source_sha256'],path
        aliases=[]
        for view,alias in [('iso_path',path),('joliet_path',joliet[path])]:
            rec=cd.get_record(**{view:alias});assert iso.extract(cd,alias,view)==original
            aliases.append(dict(view=view,path=alias,offset=iso.record_offset(SOURCE,rec),
                old_extent=rec.extent_location(),old_length=rec.data_length))
        name='win32k.sys' if 'WIN32K' in path else binary.name
        rows.append(dict(path=path,name=name.upper(),binary=str(binary),original_expanded_sha256=iso.sha(expanded),
            expanded_sha256=iso.sha(data),expanded_size=len(data),compressed=original[:2]!=b'MZ',aliases=aliases))
    layout_path='/I386/LAYOUT.INF';oldlayout=iso.extract(cd,layout_path)
    sizes={}
    for row in rows:sizes[row['name'].lower()]=max(sizes.get(row['name'].lower(),0),row['expanded_size'])
    section='';lines=[];size_updates=[]
    for line in oldlayout.decode('latin1').splitlines(keepends=True):
        header=re.match(r'\s*\[([^]]+)\]',line)
        if header:section=header[1].lower()
        match=re.match(r'^(\s*([^=\s]+)\s*=\s*[^,]*,[^,]*,)(\d+)(.*)$',line.rstrip('\r\n'))
        if section in ['sourcedisksfiles','sourcedisksfiles.x86'] and match and match[2].lower() in sizes:
            size=sizes[match[2].lower()];ending=line[len(line.rstrip('\r\n')):]
            size_updates.append(dict(name=match[2],old_size=int(match[3]),new_size=size));line=match[1]+str(size)+match[4]+ending
        lines.append(line)
    layout=''.join(lines).encode('latin1');layoutfile=WORK/'LAYOUT.INF';layoutfile.write_bytes(layout);aliases=[]
    for view,alias in [('iso_path',layout_path),('joliet_path',joliet[layout_path])]:
        rec=cd.get_record(**{view:alias});aliases.append(dict(view=view,path=alias,offset=iso.record_offset(SOURCE,rec),old_extent=rec.extent_location(),old_length=rec.data_length))
    rows.append(dict(path=layout_path,name='LAYOUT.INF',binary=str(layoutfile),expanded_sha256=iso.sha(layout),expanded_size=len(layout),compressed=False,aliases=aliases,kind='text'))
    boot=cd.eltorito_boot_catalog.initial_entry
    boot_fields={k:getattr(boot,k) for k in ['boot_indicator','boot_media_type','load_segment','system_type','sector_count','load_rba']};cd.close()
    packed=[]
    for row in rows:packed.append((row,iso.pack(row)))
    shutil.copyfile(SOURCE,DEST)
    with DEST.open('r+b') as f:
        for row,data in packed:
            f.seek(0,2);assert f.tell()%2048==0;extent=f.tell()//2048
            f.write(data);f.write(bytes(-len(data)%2048))
            for a in row['aliases']:
                for at,old,new in [(a['offset']+2,a['old_extent'],extent),(a['offset']+10,a['old_length'],len(data))]:
                    f.seek(at);assert f.read(8)==struct.pack('<I',old)+struct.pack('>I',old)
                    f.seek(at);f.write(struct.pack('<I',new)+struct.pack('>I',new))
            row.update(new_extent=extent,stored_size=len(data),stored_sha256=iso.sha(data))
        f.seek(0,2);volume=f.tell()//2048
        for sector in range(16,40):
            f.seek(sector*2048);d=f.read(2048);assert d[1:6]==b'CD001'
            if d[0]==255:break
            if d[0] in [1,2]:f.seek(sector*2048+80);f.write(struct.pack('<I',volume)+struct.pack('>I',volume))
    before,after=iso.pycdlib.PyCdlib(),iso.pycdlib.PyCdlib();before.open(str(SOURCE));after.open(str(DEST));lookup={x['path']:x for x in rows};unchanged=0
    for view in ['iso_path','joliet_path']:
        paths=iso.inventory(before,view);assert paths==iso.inventory(after,view)
        for path in paths:
            if path.upper() in lookup:
                row=lookup[path.upper()];data=iso.extract(after,path,view);assert iso.sha(data)==row['stored_sha256']
                raw=data if row.get('kind')=='text' else iso.unpack(data,'/verify/'+view+path)
                assert iso.sha(raw)==row['expanded_sha256']
            else:
                assert iso.extract(before,path,view)==iso.extract(after,path,view),(view,path);unchanged+=1
    b=after.eltorito_boot_catalog.initial_entry;assert all(getattr(b,k)==v for k,v in boot_fields.items());before.close();after.close()
    with SOURCE.open('rb') as a,DEST.open('rb') as b:
        a.seek(boot_fields['load_rba']*2048);b.seek(boot_fields['load_rba']*2048)
        assert a.read(boot_fields['sector_count']*512)==b.read(boot_fields['sector_count']*512)
    assert iso.digest(SOURCE)==SOURCE_SHA
    result=dict(version='v22',source=str(SOURCE),source_sha256=SOURCE_SHA,output=str(DEST),
        output_sha256=iso.digest(DEST),output_size=DEST.stat().st_size,patches=rows,layout_size_updates=size_updates,
        iso_joliet_payloads_verified=True,unchanged_file_aliases_verified=unchanged,boot_image_unchanged=True,
        source_unchanged=True,unit_tests=tests,active_vm_changed=False)
    (WORK/'build.json').write_text(json.dumps(result,indent=2)+'\n')
    DEST.with_suffix('.iso.sha256').write_text(result['output_sha256']+'  '+DEST.name+'\n')
    print(json.dumps({k:v for k,v in result.items() if k not in ['patches','unit_tests']},indent=2),flush=True)


if __name__=='__main__':main()
