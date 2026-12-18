from v41_common import *
import subprocess

def main():
    assert not (OUT/'metadata-history.json').exists()
    inventory=read(V40/'eleven-selector-inventory.json');names={r['module'] for r in inventory['rows']};paths=[]
    for line in subprocess.run(['rg','--files','-g','*.dll','-g','*.exe','-g','*.sys'],cwd=ROOT,capture_output=True,text=True,check=True).stdout.splitlines():
        p=ROOT/line
        if p.name.lower() in names and not any(x in p.parts for x in ['vm','superopt-v41']):paths.append(p)
    originals={};rows=[]
    for item in inventory['rows']:
        name=item['module'];candidates=[p for p in paths if p.name.lower()==name]
        preferred=ROOT/'arithmetic-v23/source'/name
        if not preferred.exists():preferred=next((p for p in candidates if 'source' in p.parts or 'winsrv-analysis' in p.parts),None)
        assert preferred is not None,('Original unavailable',name)
        original=preferred.read_bytes();originals[name]=dict(path=str(preferred),sha256=sha(preferred))
        for f in candidates:
            raw=f.read_bytes();p=pefile.PE(data=raw,fast_load=True)
            rows.append(dict(module=name,path=str(f),sha256=sha(f),bytes=len(raw),characteristics=p.FILE_HEADER.Characteristics,sections=[dict(name=s.Name.rstrip(b'\0').decode(),RVA=s.VirtualAddress,raw=s.PointerToRawData,size=s.SizeOfRawData,line_pointer=s.PointerToLinenumbers,line_count=s.NumberOfLinenumbers) for s in p.sections],debug=debug_payloads(raw),COFF=coff_contract(raw,original)))
    emit('metadata-history.json',dict(originals=originals,rows=rows,old_builder_sha256=sha(ROOT/'static_386_pe.py'),builder_findings=['normalized_layout updates debug raw pointers and preserves the overlay','finish updates relocated debug directory file pointers','nonzero real COFF line and relocation tables are not generally migrated by the old builder; the v41 transformer explicitly rejects unsupported cases','USER32 line pointer/count already exist in original; they must not be diagnosed as a newly introduced live table inside .386fix'],references=['https://learn.microsoft.com/en-us/windows/win32/debug/pe-format','https://learn.microsoft.com/en-us/windows/win32/debug/symbol-files','https://learn.microsoft.com/en-us/windows/win32/api/dbghelp/ns-dbghelp-image_debug_information']))
    emit('preservation-start.json',preserve());print('Historical metadata:',len(rows),'images;',len(originals),'module origins; protected hashes verified',flush=True)

if __name__=='__main__':main()
