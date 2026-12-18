"""v41-only destinations; historical sources and media are read-only."""
from selector_performance_v40 import ROOT,PROFILES,pefile,core,DELTAS,mapped,relocations,put
from pathlib import Path
import hashlib,json,struct,os
OUT=ROOT/'superopt-v41';OUT.mkdir(exist_ok=True)
V40=ROOT/'superopt-v40'
def sha(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(Path(p).read_text(encoding='utf-8'))
def emit(name,obj):put(OUT/name,(json.dumps(obj,indent=2)+'\n').encode())
def checksum(raw):
    b=bytearray(raw);p=pefile.PE(data=b);at=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');struct.pack_into('<I',b,at,0);p=pefile.PE(data=b);struct.pack_into('<I',b,at,p.generate_checksum());return bytes(b)
def preserve():
    checks=[]
    for r in read(V40/'preservation.json')['checks']:
        actual=sha(r['path']);checks.append(dict(path=r['path'],expected=r['expected'],actual=actual,passed=actual==r['expected']))
    seal=read(V40/'EVIDENCE-SEAL.json')
    sealed=[dict(path=r['path'],passed=sha(ROOT/r['path'])==r['sha256']) for r in seal['artifacts']]
    assert all(r['passed'] for r in checks+sealed)
    return dict(protected=checks,v40_sealed=sealed,passed=True)

def debug_payloads(raw):
    p=pefile.PE(data=raw,fast_load=True);p.parse_data_directories(directories=[6]);out=[]
    for d in getattr(p,'DIRECTORY_ENTRY_DEBUG',[]):
        s=d.struct;assert 0<=s.PointerToRawData<=len(raw) and s.PointerToRawData+s.SizeOfData<=len(raw)
        b=raw[s.PointerToRawData:s.PointerToRawData+s.SizeOfData]
        misc=None
        if s.Type==4 and len(b)>=12:
            typ,length,unicode=struct.unpack_from('<IIB',b)
            if typ==1 and 12<=length<=len(b):misc=b[12:length].decode('utf-16le' if unicode else 'ascii',errors='replace').split('\0')[0]
        out.append(dict(type=s.Type,size=s.SizeOfData,pointer=s.PointerToRawData,rva=s.AddressOfRawData,sha256=hashlib.sha256(b).hexdigest(),misc_path=misc))
    return out

def coff_contract(raw,original):
    p=pefile.PE(data=raw,fast_load=True);q=pefile.PE(data=original,fast_load=True);original_debug=debug_payloads(original);rows=[]
    for s in p.sections:
        if not (s.PointerToLinenumbers or s.NumberOfLinenumbers):continue
        old=next((t for t in q.sections if t.Name==s.Name),None)
        same=old is not None and (old.PointerToLinenumbers,old.NumberOfLinenumbers)==(s.PointerToLinenumbers,s.NumberOfLinenumbers)
        outside=old is not None and old.PointerToLinenumbers+6*old.NumberOfLinenumbers>len(original)
        inherited=bool(same and outside and q.FILE_HEADER.Characteristics&0x200 and any(d['misc_path'] and d['misc_path'].lower().endswith('.dbg') for d in original_debug))
        rows.append(dict(section=s.Name.rstrip(b'\0').decode(),pointer=s.PointerToLinenumbers,count=s.NumberOfLinenumbers,same_as_original=same,original_extent_outside_file=outside,classification='INHERITED_EXTERNAL_OR_STALE_SPLIT_DEBUG_DESCRIPTOR' if inherited else 'FILE_TABLE_REQUIRES_PRESERVATION',policy='preserve descriptor verbatim, do not reinterpret as a new live table' if inherited else 'preserve real table or reject transformation',external_DBG_resolved=False))
    return rows
