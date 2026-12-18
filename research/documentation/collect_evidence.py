"""Read-only documentation audit. Writes only under documentation/."""
from pathlib import Path
import sys, json, hashlib, io, csv, shutil, struct, collections, datetime
ROOT=Path(__file__).resolve().parent.parent
OUT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT.parent/'xp486-cpuid/tools/python'), str(ROOT/'tools/python')]
import pefile, pycdlib

def sha(data): return hashlib.sha256(data).hexdigest()
def dump(path,data): path.write_text(json.dumps(data,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
def csvout(path, rows):
    with path.open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
def extract(cd, path, key='iso_path'):
    s=io.BytesIO(); cd.get_file_from_iso_fp(s,**{key:path});return s.getvalue()
def hx(n): return f'0x{n:X}'
def ranges(a,b):
    i=0
    while i<min(len(a),len(b)):
        if a[i]==b[i]:i+=1;continue
        st=i
        while i<min(len(a),len(b)) and a[i]!=b[i]:i+=1
        yield st,a[st:i],b[st:i]

def main():
    for d in ['catalog','evidence/reports','evidence/manifests','evidence/scripts','assets']:(OUT/d).mkdir(parents=True,exist_ok=True)
    for p in ROOT.glob('*.py'):shutil.copy2(p,OUT/'evidence/scripts'/p.name)
    for p in (ROOT/'reports').glob('*.json'):shutil.copy2(p,OUT/'evidence/reports'/p.name)
    manifests={}
    versions=['v2','v3','v3b','v4','v5','v6','v7','v8','v9','v10','v11','v12']
    for version in versions:
        for name in ['ntoskrnl.exe','ntkrnlmp.exe']:
            d=ROOT/f'kernel-386-{version}'
            m=json.loads((d/(name+'.manifest.json')).read_text())
            manifests[(version,name)]=m
            dst=OUT/'evidence/manifests'/version;dst.mkdir(exist_ok=True)
            shutil.copy2(d/(name+'.manifest.json'),dst/(name+'.manifest.json'))
            for p in d.glob(name+'*.asm'):shutil.copy2(p,dst/p.name)
    boot=ROOT/'bootloader-386'
    for p in boot.glob('*.asm'):shutil.copy2(p,OUT/'evidence/scripts'/p.name)
    screenshot=ROOT.parent/'Windows NT4 - System Properties - 80386.png'
    shutil.copy2(screenshot,OUT/'assets/system-properties-80386.png')
    observed={'scope':'Later desktop observation, separate from earlier running installation capture.',
              'date':'2026-10-05','os_display':'Microsoft Windows NT 4.00.1381','cpu_display':'80386-D1',
              'ram_display':'31,932 KB RAM','screenshot_sha256':sha(screenshot.read_bytes()),
              'screenshot':'assets/system-properties-80386.png',
              'source':'86Box native screenshot Monitor_1_20261005-003336-570.png; user reported desktop reached.',
              'service_pack_note':'No independently verified final SP6a installation; filename alone is not proof.'}
    dump(OUT/'evidence/desktop-observation.json',observed)
    shutil.copy2(ROOT/'vm/original-386/86box.cfg',OUT/'evidence/86box.cfg')
    originals={name:(ROOT/'nt4alive-original'/name).read_bytes() for name in ['ntoskrnl.exe','ntkrnlmp.exe','setupldr.bin']}
    media=[];binary_changes=[];kernelmeta=[];boot_ref=None
    paths=[ROOT.parent/'WinNT4EN_SP6.NT4ALIVE.iso']+sorted(ROOT.parent.glob('Windows NT 4.0 - 386 *experimental.iso'))
    catalog_only='--catalog-only' in sys.argv
    if catalog_only:paths=[]
    recorded={}
    for p in (ROOT/'reports').glob('*.json'):
        d=json.loads(p.read_text())
        if isinstance(d,dict) and 'output_sha256' in d and 'output' in d:recorded[Path(d['output']).name]=d['output_sha256']
    for p in paths:
        with p.open('rb') as f:digest=hashlib.file_digest(f,'sha256').hexdigest()
        version='source' if p.name.startswith('WinNT') else 'installer' if 'installer' in p.name else p.name.split('kernel ')[1].split(' ')[0]
        cd=pycdlib.PyCdlib();cd.open(str(p)); bootable=bool(cd.eltorito_boot_catalog)
        bc=cd.eltorito_boot_catalog
        be=bc.initial_entry if bc else None
        boot_hash=None
        if be:
            with p.open('rb') as f:f.seek(be.load_rba*2048);boot_hash=sha(f.read(be.sector_count*512))
        if version=='source':boot_ref=boot_hash
        entry={'version':version,'filename':p.name,'size_bytes':p.stat().st_size,'sha256':digest,
               'recorded_sha256':recorded.get(p.name),'recorded_hash_matches':digest==recorded[p.name] if p.name in recorded else None,
               'bootable_el_torito':bootable,'boot_load_rba':be.load_rba if be else None,'boot_sector_count_512':be.sector_count if be else None,
               'boot_loaded_bytes_sha256':boot_hash,'loaded_boot_image_matches_source':boot_hash==boot_ref,'payloads':{}}
        for name in ['setupldr.bin','ntoskrnl.exe','ntkrnlmp.exe']:
            data=extract(cd,'/I386/'+name.upper());j=extract(cd,'/I386/'+name.upper(),'joliet_path')
            assert data==j,(p.name,name,'aliases differ')
            rec=cd.get_record(iso_path='/I386/'+name.upper())
            pe=pefile.PE(data=data) if name!='setupldr.bin' else None
            payload={'sha256':sha(data),'size_bytes':len(data),'iso_extent':rec.extent_location(),'iso_joliet_equal':True}
            if pe:payload.update({
                     'image_base':hx(pe.OPTIONAL_HEADER.ImageBase),'size_of_image':hx(pe.OPTIONAL_HEADER.SizeOfImage),
                     'checksum':hx(pe.OPTIONAL_HEADER.CheckSum),'computed_checksum':hx(pe.generate_checksum()),
                     'sections':[{'name':s.Name.rstrip(b'\0').decode(),'rva':hx(s.VirtualAddress),
                                  'virtual_size':hx(s.Misc_VirtualSize),'raw_offset':hx(s.PointerToRawData),
                                  'raw_size':hx(s.SizeOfRawData),'characteristics':hx(s.Characteristics)} for s in pe.sections],
                     'relocation_directory_rva':hx(pe.OPTIONAL_HEADER.DATA_DIRECTORY[5].VirtualAddress),
                     'iso_joliet_equal':True})
            entry['payloads'][name]=payload
            if name!='setupldr.bin':
                m=manifests[('v12',name)];cfg=m['config']
                pairs=[('cpu_gate',cfg['gate'],1),('invalid_opcode_hook',cfg['hook'],6),('page_fault_call',m['cow_pf_call_rva'],5)]
                for label,rva,size in pairs:
                    off=pe.get_offset_from_rva(rva);origpe=pefile.PE(data=originals[name]);origoff=origpe.get_offset_from_rva(rva)
                    binary_changes.append({'iso_version':version,'binary':name,'site':label,'rva':hx(rva),
                       'preferred_va':hx(pe.OPTIONAL_HEADER.ImageBase+rva),'file_offset':hx(off),
                       'iso_absolute_offset':hx(rec.extent_location()*2048+off),
                       'original_bytes':originals[name][origoff:origoff+size].hex(' '),'actual_bytes':data[off:off+size].hex(' '),
                       'changed':data[off:off+size]!=originals[name][origoff:origoff+size]})
                # Complete original-length file diff, plus exact appended bytes range.
                diffdir=OUT/'catalog/binary-diffs';diffdir.mkdir(exist_ok=True)
                diffrows=[{'file_offset':hx(off),'length':len(a),'original_hex':a.hex(),'patched_hex':b.hex()} for off,a,b in ranges(originals[name],data)]
                if len(data)>len(originals[name]):diffrows.append({'file_offset':hx(len(originals[name])),'length':len(data)-len(originals[name]),'original_hex':'','patched_hex':data[len(originals[name]):].hex()})
                if diffrows:csvout(diffdir/f'{version}-{name}.csv',diffrows)
                ref=manifests.get((version if version!='v2c' else 'v2',name))
                kernelmeta.append({'version':version,'binary':name,'sha256':sha(data),'size_bytes':len(data),
                                   'matches_saved_stage_manifest':sha(data)==ref['output_sha256'] if ref else None,
                                   'reloc_rva':payload['relocation_directory_rva'],
                                   'last_two_sections':payload['sections'][-2:]})
            else:
                off=0x17e2b
                binary_changes.append({'iso_version':version,'binary':name,'site':'installer_cpu_gate','rva':'file offset; not RVA',
                    'preferred_va':'','file_offset':hx(off),'iso_absolute_offset':hx(rec.extent_location()*2048+off),
                    'original_bytes':originals[name][off:off+1].hex(),'actual_bytes':data[off:off+1].hex(),
                    'changed':data[off:off+1]!=originals[name][off:off+1]})
        cd.close();media.append(entry)
        print('Verified',version,digest,flush=True)
    assert all(x['recorded_hash_matches'] is not False for x in media)
    assert all(x['bootable_el_torito'] and x['loaded_boot_image_matches_source'] for x in media)
    if catalog_only:
        media=json.loads((OUT/'catalog/iso-inventory.json').read_text())
        assert len(media)==17
    else:
        dump(OUT/'catalog/iso-inventory.json',media);dump(OUT/'catalog/kernel-layouts.json',kernelmeta)
        csvout(OUT/'catalog/iso-inventory.csv',[{k:v for k,v in x.items() if k!='payloads'} for x in media])
        csvout(OUT/'catalog/physical-patch-sites.csv',binary_changes)
    # Distinct allowed instruction forms. User sublists overlap: count each form once.
    sites={}
    for version in versions:
        for name in ['ntoskrnl.exe','ntkrnlmp.exe']:
            m=manifests[(version,name)]
            lists=[(name,m['items']),('ntfs.sys',m.get('driver_items',[])),('win32k.sys',m.get('win32k_items',[])),('vga.dll',m.get('vga_items',[]))]
            lists += [(x.get('module','ntdll.dll'),[x]) for x in m.get('user_items',[])]
            for module,items in lists:
                for x in items:
                    key=(module,x['rva'],x['bytes'])
                    if key not in sites:sites[key]={'module':module,'rva':hx(x['rva']),'bytes':x['bytes'],
                        'instruction':x.get('asm',x['op']+' '+x.get('dest_register','')),'operation':x['op'],
                        'first_manifest_version':version,'last_manifest_version':version,'variants':set(),
                        'function':x.get('function',''),'covered_by_kernels':set(),'manifest_versions':set()}
                    z=sites[key];z['last_manifest_version']=version;z['variants'].add(x.get('variant',''));z['covered_by_kernels'].add(name);z['manifest_versions'].add(version)
    module_sources={'ntoskrnl.exe':ROOT/'nt4alive-original/ntoskrnl.exe','ntkrnlmp.exe':ROOT/'nt4alive-original/ntkrnlmp.exe',
        'ntdll.dll':ROOT/'nt4alive-original/ntdll.dll','kernel32.dll':ROOT/'nt4alive-original/kernel32.dll',
        'ntfs.sys':ROOT/'nt4alive-original/ntfs.sys','win32k.sys':ROOT/'nt4alive-original/win32k.sys',
        'csrsrv.dll':ROOT/'reports/winsrv-analysis/csrsrv.dll','vga.dll':ROOT/'reports/winsrv-analysis/vga.dll'}
    rows=[]
    for key,z in sorted(sites.items()):
        src=module_sources[z['module']];data=src.read_bytes();pe=pefile.PE(data=data);rva=int(z['rva'],16)
        off=pe.get_offset_from_rva(rva)
        variants=','.join(sorted(v for v in z['variants'] if v))
        if variants=='up' and z['module']=='kernel32.dll':src=ROOT/'reports/winsrv-analysis/installed-kernel32.dll';data=src.read_bytes();pe=pefile.PE(data=data);off=pe.get_offset_from_rva(rva)
        elif z['module']=='ntdll.dll' and z['first_manifest_version']=='v5':
            src=ROOT/'reports/installed-boot/disk.img-ntdll.dll';data=src.read_bytes();pe=pefile.PE(data=data);off=pe.get_offset_from_rva(rva)
            variants='up'
            assert pe.get_data(rva-1,1)==b'\x90'
        assert pe.get_data(rva,len(bytes.fromhex(z['bytes']))).hex()==z['bytes'],key
        z.update(file_offset=hx(off),preferred_va=hx(pe.OPTIONAL_HEADER.ImageBase+rva),source_sha256=sha(data),
                 source_evidence=str(src.relative_to(ROOT)).replace('\\','/'),variants=variants,
                 covered_by_kernels=','.join(sorted(z['covered_by_kernels'])),manifest_versions=','.join(v for v in versions if v in z['manifest_versions']),
                 address_policy='dynamic module base + RVA' if z['module'] in ['ntfs.sys','win32k.sys','vga.dll'] else 'kernel base + RVA' if z['module'] in ['ntoskrnl.exe','ntkrnlmp.exe'] else 'fixed user image base + RVA')
        rows.append(z)
    dump(OUT/'catalog/instruction-sites.json',rows);csvout(OUT/'catalog/instruction-sites.csv',rows)
    counts=collections.Counter(x['module'] for x in rows);ops=collections.Counter(x['operation'] for x in rows)
    dump(OUT/'catalog/audit-summary.json',{'iso_count':len(media),'site_count':len(rows),'modules':dict(counts),'operations':dict(ops),
          'all_iso_hashes_match_recorded_where_available':True,'all_boot_loaded_bytes_match_source':True,
          'all_iso_joliet_kernel_loader_payloads_match':True,'all_instruction_bytes_match_verified_source_variant':True,
          'generation_date':'2026-10-05'})
    md=['# Catálogo completo / Complete catalog','',
        'RVA = dirección relativa a la imagen / image-relative address. File offset = desplazamiento dentro del PE / offset inside PE.',
        'VA is the preferred image address; NTFS, WIN32K and VGA are matched at their actual loaded base. Bytes remain in the DLL/driver; the kernel emulates the instruction on #UD.',
        'Las listas de manifiesto empiezan en v2c para v2; los prototipos v2/v2b se describen por sus ISO reales en kernel-layouts.json. / The saved v2 manifest represents v2c, not the earlier layouts.', '']
    for module in counts:
        md += [f'## {module} ({counts[module]})','', '| RVA | File offset | Preferred VA | Bytes | Instruction | First version | Variant/function |','| --- | --- | --- | --- | --- | --- | --- |']
        for z in rows:
            if z['module']==module:md.append(f"| {z['rva']} | {z['file_offset']} | {z['preferred_va']} | `{z['bytes']}` | `{z['instruction']}` | {'v2c (saved v2)' if z['first_manifest_version']=='v2' else z['first_manifest_version']} | {z['variants']} {z['function']} |")
        md.append('')
    (OUT/'catalog/INSTRUCTION-CATALOG.md').write_text('\n'.join(md)+'\n',encoding='utf-8')
    print('SUMMARY',dict(counts),dict(ops),'TOTAL',len(rows))

if __name__=='__main__':main()
