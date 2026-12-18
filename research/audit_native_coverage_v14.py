"""Inventory all installed PE files and audit native dependency closure."""
from pathlib import Path
import json,hashlib,sys
from static_386_plan import inspect,OUT
from inspect_installed_boot import FAT16
import pefile
ROOT=Path(__file__).resolve().parent

def main():
    fs=FAT16(ROOT/'vm/original-386/disk-386-v13.img');images={}
    for path in fs.files:
        data=fs.content(path)
        if not data.startswith(b'MZ'):continue
        try:
            p=pefile.PE(data=data,fast_load=True);p.parse_data_directories([1])
        except pefile.PEFormatError:continue
        images[path]={'name':path.rsplit('/',1)[1].lower(),'data':data,
                      'imports':[x.dll.decode().lower() for x in getattr(p,'DIRECTORY_ENTRY_IMPORT',[])]}
    fs.close();native={'ntoskrnl.exe','ntkrnlmp.exe','hal.dll','win32k.sys'}
    while True:
        found={m['name'] for m in images.values() if m['name'].endswith('.sys') or any(n in native or n.endswith('.sys') for n in m['imports'])}
        if found<=native:break
        native|=found
    plans={x['name']:x for x in json.loads((OUT/'static-plan.json').read_text())['modules']};rows=[];missed=[]
    for path,m in images.items():
        if m['name'] not in native:continue
        if m['name'] in ['ntoskrnl.exe','ntkrnlmp.exe']:
            plan=plans[m['name']]
            assert hashlib.sha256(m['data']).hexdigest()==plan['sha256']
            scope='Known original sites; retained user-mode emulation native copies excluded.'
        else:plan,_=inspect(m['data']);scope='All executable sections, linear decoding with data skips.'
        row={'guest_path':path,'name':m['name'],'sha256':hashlib.sha256(m['data']).hexdigest(),
             'sites':len(plan['items']),'bswap_sites':[hex(x['rva']) for x in plan['items'] if x['op']=='bswap'],
             'unsupported':plan['rejected'],'unplanned':len(plan['failed']),'excluded_data':plan.get('excluded_data',[]),'scope':scope}
        if plan['items']:
            assert m['name'] in plans,'Uncovered native module: '+path
            assert {x['rva'] for x in plan['items']}=={x['rva'] for x in plans[m['name']]['items']}
        if plan['rejected'] or plan['failed']:missed.append(path)
        rows.append(row)
    result={'all_installed_pe_files':len(images),'native_images':len(rows),'uncovered_native_images':missed,
            'total_bswap_sites':sum(len(x['bswap_sites']) for x in rows),'images':rows,
            'limits':'Static disassembly is not a proof of reachability or coverage of self-modifying or dynamically generated code.'}
    assert not missed
    (ROOT/'reports/kernel-386-v14-extra-kernel-audit.json').write_text(json.dumps(result,indent=2)+'\n')
    print({k:v for k,v in result.items() if k!='images'},flush=True)
if __name__=='__main__':main()
