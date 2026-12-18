"""Check local original application against the immutable NT4 reference, not host DLLs."""
from v51_common import *
from inspect_installed_boot import FAT16
import re
def main():
    record=read(OUT/'StreetChaves-local-prerequisites.json');path=Path(record['path']);assert sha(path)==record['sha256']
    disk=PREV/'directdraw-s3-386-r1/vm/disk-cas-lab.img';fs=FAT16(disk);checks=[];cache={}
    try:
        for item in record['imports']:
            name=item['dll'].upper();guest='/WINNT/SYSTEM32/'+name
            if name not in cache:
                if guest not in fs.files:cache[name]=None
                else:
                    raw=fs.content(guest);p=pe(raw)
                    cache[name]=dict(sha256=hashlib.sha256(raw).hexdigest(),exports={e.name.decode():e.forwarder.decode()if e.forwarder else None for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name})
            module=cache[name]
            checks.append(dict(dll=name,sha256=module['sha256']if module else None,missing_DLL=module is None,
                missing_imports=[n for n in item['names']if module is None or n not in module['exports']]))
        optional=[]
        for name in ['DDRAW.DLL','DSOUND.DLL','DINPUT.DLL']:
            guest='/WINNT/SYSTEM32/'+name
            if guest not in fs.files:optional.append(dict(dll=name,present=False));continue
            raw=fs.content(guest);p=pe(raw);exports=[e.name.decode()for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name]
            optional.append(dict(dll=name,present=True,sha256=hashlib.sha256(raw).hexdigest(),creation_exports=[n for n in exports if 'Create'in n]))
    finally:fs.close()
    strings=[s.decode('latin1')for s in re.findall(rb'[ -~]{6,}',path.read_bytes())if re.search(rb'DirectDraw|DirectSound|ddraw|dsound|DirectInput|dinput',s,re.I)]
    assets=[]
    for directory in record['assets']:
        for file in sorted((path.parent/directory).glob('*')):
            if file.is_file():assets.append(dict(source=str(file),relative=str(file.relative_to(path.parent)),bytes=file.stat().st_size,sha256=sha(file)))
    report=dict(source_application=str(path),application_sha256=sha(path),NT4_reference_disk=str(disk),
        imports=checks,all_static_imports_present=all(not r['missing_DLL']and not r['missing_imports']for r in checks),
        dynamic_components=optional,dynamic_strings=strings,assets=assets,total_asset_bytes=sum(r['bytes']for r in assets),
        local_historical_CPU_audit=str(path.parent/'auditoria_cpu/INFORME_CPU.txt'),
        historical_CPU_audit_sha256=sha(path.parent/'auditoria_cpu/INFORME_CPU.txt'),
        original_application_not_modified=True,downloaded=False,application_executed=False,
        decision='Attempt a bounded private functional launch only if static imports and assets are available; dynamic DirectX/device compatibility remains a runtime question')
    emit('StreetChaves-NT4-compatibility-preflight.json',report)
    print('Static imports all present:',report['all_static_imports_present'],'assets',len(assets),report['total_asset_bytes'],'bytes',flush=True)
    print('Dynamic components',optional,'dynamic strings',strings,flush=True)
if __name__=='__main__':main()
