"""Append only verified v25 payloads to v22; retain every old ISO and boot image."""
from build_boolean_v25 import *
import make_fast_cas_iso as iso
import re
WORK=DEST/'iso'
OUTPUT=ROOT.parent/'Windows NT 4.0 - 386 v25 boolean contexts experimental.iso'

def gather(source):
    assert iso.digest(source)==SOURCE_SHA;assert json.loads((DEST/'initializer-tests.json').read_text())['passed']
    cd=iso.pycdlib.PyCdlib();cd.open(str(source));paths=iso.inventory(cd,'iso_path');joliet={p.upper():p for p in iso.inventory(cd,'joliet_path')};known={r['path']:r['key'] for r in json.loads((OUT/'sources.json').read_text())['modules']}
    for key in ['afd.sys','ntfs.sys']:
        hits=[p for p in paths if p.startswith('/I386/') and p.rsplit('/',1)[-1].split(';')[0] in [key.upper(),key[:-1].upper()+'_']];assert hits
        for path in hits:known[path]=key
    patches=[];variants=[];sizes={}
    def aliases(path,old):
        out=[]
        for view,alias in [('iso_path',path),('joliet_path',joliet[path.upper()])]:
            record=cd.get_record(**{view:alias});assert iso.extract(cd,alias,view)==old;out.append(dict(view=view,path=alias,offset=iso.record_offset(source,record),old_extent=record.extent_location(),old_length=record.data_length))
        return out
    for path,key in sorted(known.items()):
        binary=DEST/'full'/key;payload=binary.read_bytes();original=iso.extract(cd,path);expanded=iso.unpack(original,path);assert core.sha(expanded)==core.sha((OUT/'source'/key).read_bytes()),(path,key,'source mismatch')
        if payload==expanded:continue
        assert pefile.PE(data=payload).verify_checksum();name=key.removeprefix('up-').upper();sizes[name.lower()]=max(sizes.get(name.lower(),0),len(payload))
        patches.append(dict(path=path,name=name,module=key,binary=str(binary),original_sha256=core.sha(original),original_expanded_sha256=core.sha(expanded),expanded_sha256=core.sha(payload),expanded_size=len(payload),compressed=original[:2]!=b'MZ',aliases=aliases(path,original)))
    layoutpath='/I386/LAYOUT.INF';layout=iso.extract(cd,layoutpath);section='';updated=[];layoutrows=[]
    for line in layout.decode('latin1').splitlines(keepends=True):
        h=re.match(r'\s*\[([^]]+)\]',line)
        if h:section=h[1].lower()
        m=re.match(r'^(\s*([^=\s]+)\s*=\s*[^,]*,[^,]*,)(\d+)(.*)$',line.rstrip('\r\n'))
        if section=='sourcedisksfiles' and m and m[2].lower() in sizes:
            size=sizes[m[2].lower()];layoutrows.append(dict(name=m[2],old_size=int(m[3]),new_size=size));line=m[1]+str(size)+m[4]+line[len(line.rstrip('\r\n')):]
        updated.append(line)
    assert layoutrows;out=''.join(updated).encode('latin1');file=WORK/'LAYOUT.INF';file.write_bytes(out);patches.append(dict(path=layoutpath,name='LAYOUT.INF',binary=str(file),original_sha256=core.sha(layout),original_expanded_sha256=core.sha(layout),expanded_sha256=core.sha(out),expanded_size=len(out),compressed=False,aliases=aliases(layoutpath,layout),kind='text'))
    boot=cd.eltorito_boot_catalog.initial_entry;bootfields={k:getattr(boot,k) for k in ['boot_indicator','boot_media_type','load_segment','system_type','sector_count','load_rba']};cd.close()
    plan=dict(source=str(source),source_sha256=SOURCE_SHA,version='v25-boundary-preserving-Boolean-experimental',patches=patches,variants=variants,layout_size_updates=layoutrows,boot=bootfields,boolean_sites=86,aggressive_two_instruction_forms_applied=0,production_winlogon_unmodified=True,NT4_UP_MP_variants_distinct=True,prior_full_v24_improvements_integrated=True)
    (WORK/'plan.json').write_text(json.dumps(plan,indent=2)+'\n');return plan

def main():
    WORK.mkdir(exist_ok=True);iso.WORK=WORK;iso.SOURCE_SHA=SOURCE_SHA;iso.gather=gather;result=iso.build(SOURCE,OUTPUT);OUTPUT.with_suffix('.iso.sha256').write_text(result['output_sha256']+'  '+OUTPUT.name+'\n',encoding='ascii');print('New ISO built',OUTPUT,result['output_sha256'],flush=True)

if __name__=='__main__':main()
