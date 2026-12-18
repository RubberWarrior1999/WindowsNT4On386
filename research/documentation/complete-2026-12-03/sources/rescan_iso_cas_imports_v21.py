"""Independent lightweight IAT/thunk/register-alias cross-check of CD CAS calls."""
from pathlib import Path
import bisect,json,re,sys
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from static_386_plan import metadata_ranges
OUT=ROOT/'reports/cas-expanded-v21'


def main():
    report=json.loads((OUT/'review.json').read_text());calls=[]
    old=json.loads((ROOT/'reports/cas-zero-v20/import-call-sites.json').read_text())
    known={(x['module'].lower(),int(x['call_rva'],16)) for x in old['sites'] if x['api']=='InterlockedCompareExchange'}
    absolute=re.compile(r'^dword ptr \[(0x[0-9a-f]+)\]$')
    for entry in report['inventory']:
        if not entry.get('compareexchange_import'):continue
        file=OUT/'candidates'/(entry['sha256']+'-'+entry['name']);p=pefile.PE(data=file.read_bytes())
        slots={x.address:x.name.decode() for dep in getattr(p,'DIRECTORY_ENTRY_IMPORT',[]) for x in dep.imports if x.name==b'InterlockedCompareExchange'}
        md=Cs(CS_ARCH_X86,CS_MODE_32);md.skipdata=True;inst=[]
        ranges=metadata_ranges(p)
        for sec in p.sections:
            if sec.Characteristics&0x20000000:
                inst.extend((a,n,m,o) for a,n,m,o in md.disasm_lite(sec.get_data(),sec.VirtualAddress)
                            if not any(a<b and a+n>start for start,b,_ in ranges))
        stubs={};entries={x.address for x in p.DIRECTORY_ENTRY_EXPORT.symbols} if hasattr(p,'DIRECTORY_ENTRY_EXPORT') else set()
        for a,n,m,o in inst:
            if m=='jmp':
                hit=absolute.match(o)
                if hit and int(hit[1],16) in slots:stubs[a]=slots[int(hit[1],16)]
            if (m.startswith('j') or m=='call') and o.startswith('0x'):
                try:entries.add(int(o,16))
                except ValueError:pass
        aliases={};detail=Cs(CS_ARCH_X86,CS_MODE_32);detail.detail=True
        for index,(a,n,m,o) in enumerate(inst):
            if a in entries:aliases.clear()
            if m=='call':
                api=None;origin=None;hit=absolute.match(o)
                if hit:api=slots.get(int(hit[1],16));origin='direct_IAT'
                elif o.startswith('0x'):api=stubs.get(int(o,16));origin='import_thunk'
                elif o in aliases:api=aliases[o];origin='local_register_alias'
                if api:
                    calls.append(dict(module=entry['name'],path=entry['path'],sha256=entry['sha256'],rva=hex(a),api=api,origin=origin,
                        already_reviewed_name_and_rva=(entry['name'],a) in known,
                        context=[dict(rva=hex(aa),asm=mm+' '+oo,bytes=p.get_data(aa,nn).hex())
                                 for aa,nn,mm,oo in inst[max(0,index-18):index+25]]))
                aliases.clear();continue
            if m.startswith('j') or m.startswith('loop') or m.startswith('ret') or m in ['int','int3','iret','iretd']:
                aliases.clear();continue
            new=None
            match=re.match(r'^(e[a-z]{2}), dword ptr \[(0x[0-9a-f]+)\]$',o) if m=='mov' else None
            if match and int(match[2],16) in slots:new=(match[1],slots[int(match[2],16)])
            if aliases:
                decoded=list(detail.disasm(p.get_data(a,n),a))
                if not decoded:aliases.clear()
                else:
                    _,writes=decoded[0].regs_access()
                    for reg in writes:aliases.pop(decoded[0].reg_name(reg),None)
            if new:aliases[new[0]]=new[1]
    previous={(x['module'],x['rva']) for x in report['calls']}
    assert previous <= {(x['module'],x['rva']) for x in calls},'Independent scan missed prior direct calls'
    report.update(calls=calls,compareexchange_calls=len(calls),
        new_name_rva_calls=sum(not x['already_reviewed_name_and_rva'] for x in calls),
        independent_import_rescan=True,import_call_methods=['direct IAT','relative import thunk','local register alias'])
    (OUT/'review.json').write_text(json.dumps(report,indent=2)+'\n')
    result=dict(passed=True,modules=sum(x.get('compareexchange_import',False) for x in report['inventory']),
        total_calls=len(calls),new_calls=report['new_name_rva_calls'],origins={k:sum(x['origin']==k for x in calls) for k in ['direct_IAT','import_thunk','local_register_alias']})
    (OUT/'import-cross-check.json').write_text(json.dumps(result,indent=2)+'\n');print(result,flush=True)


if __name__=='__main__':main()
