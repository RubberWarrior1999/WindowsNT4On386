"""Read version resources without promoting their contents to vendor authentication."""
from v55_common import *
import pefile

def main():
    paths=[OUT/'original-sources/ntoskrnl.exe',OUT/'original-sources/ntkrnlmp.exe',OUT/'original-sources/ntdll.dll',
        ROOT/'reports/installed-boot/disk.img-hal.dll',ROOT/'kernel-386-v16/user-source/kernel32.dll']
    rows=[]
    def version(a,b):return [a>>16,a&65535,b>>16,b&65535]
    for path in paths:
        p=pe(path.read_bytes());p.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE']])
        fixed=getattr(p,'VS_FIXEDFILEINFO',[]);strings={}
        for group in getattr(p,'FileInfo',[]):
            for block in group:
                for table in getattr(block,'StringTable',[]):
                    for k,v in table.entries.items():strings[k.decode(errors='replace')]=v.decode(errors='replace')
        rows.append(dict(path=str(path.relative_to(ROOT)),sha256=sha(path),
            FileVersion=version(fixed[0].FileVersionMS,fixed[0].FileVersionLS)if fixed else None,
            ProductVersion=version(fixed[0].ProductVersionMS,fixed[0].ProductVersionLS)if fixed else None,
            strings=strings,missing_fixed_resource=not fixed))
    emit('historical-source-version-metadata.json',dict(rows=rows,
        version_resource_is_metadata_not_vendor_authenticity_certificate=True,
        service_pack_not_inferred_from_build_number_alone=True,
        normalized_kernel32_not_claimed_pristine_whole_original=True))
    print([(r['path'],r['FileVersion'],r['strings'].get('FileVersion'))for r in rows])

if __name__=='__main__':main()
