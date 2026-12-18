"""Identify current on-disk import consumers from the latest sealed guest delta."""
from v57_common import *
from delta_reader_v57 import DeltaDisk,DeltaFAT16

def main():
    checkpoint=OUT/'paint-regression386-r1-compact-checkpoint.json';fs=DeltaFAT16(DeltaDisk(checkpoint,'disk-cas-lab.img'));rows=[];scanned=[];fail=[]
    try:
        for path,entry in sorted(fs.files.items()):
            if not path.startswith('/WINNT/SYSTEM32/')or path.rsplit('.',1)[-1]not in ['SYS','DLL']:continue
            data=fs.content(path)
            if not data.startswith(b'MZ'):continue
            try:p=pe(data)
            except Exception as error:fail.append(dict(path=path,error=type(error).__name__));continue
            imports=[dict(provider=d.dll.decode(),symbol=e.name.decode(),IAT_VA=e.address,IAT_RVA=e.address-p.OPTIONAL_HEADER.ImageBase)
                for d in getattr(p,'DIRECTORY_ENTRY_IMPORT',[])for e in d.imports if e.name==b'I386StaticPrepareWrite']
            digest=hashlib.sha256(data).hexdigest();scanned.append(dict(path=path,bytes=len(data),sha256=digest,helper_imports=len(imports)))
            if not imports:continue
            name=path.rsplit('/',1)[-1].lower();output=OUT/'context-zero20/import-consumers/images'/name;put(output,data)
            rows.append(dict(path=path,name=name,canonical_sha256=digest,image=str(output.relative_to(ROOT)),preferred_base=p.OPTIONAL_HEADER.ImageBase,SizeOfImage=p.OPTIONAL_HEADER.SizeOfImage,imports=imports,
                same_as_v44_reference=sha(REF/'sources'/name)==digest if(REF/'sources'/name).exists()else None))
    finally:fs.close()
    emit('context-zero20/import-consumers/inventory.json',dict(time_UTC=utcnow(),source_checkpoint=str(checkpoint.relative_to(ROOT)),source_checkpoint_sha256=sha(checkpoint),
        ZIP_CRC_base_and_reconstructed_disk_SHA256_verified=True,read_only_delta_overlay_no_WORK_access_or_disk_copy=True,
        system32_SYS_DLL_PE_files_scanned=len(scanned),scan_rows=scanned,unparsed=fail,importers=rows,
        import_presence_not_dynamic_invocation_or_complete_indirect_census=True,
        no_other_OS_binary_structures_or_certificates_transferred=True,no_CPU_PIT_OS_campaign_replayed=True))
    print('Canonical guest PrepareWrite importers:',[(r['name'],r['same_as_v44_reference'])for r in rows],';scanned',len(scanned),'PEs, parse failures',len(fail),'no WORK/disk copy',flush=True)

if __name__=='__main__':main()
