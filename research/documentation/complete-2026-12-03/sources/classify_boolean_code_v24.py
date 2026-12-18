"""Stronger positive code evidence without interpreting relocation data as code."""
from boolean_v24 import *

def main():
    folder=ROOT/'boolean-v24';output=[];totals=collections.Counter()
    for source in sorted((OUT/'source').glob('*')):
        paths=[folder/(source.name+'.json'),folder/'advanced'/(source.name+'.json')];candidates=[]
        for path in paths:
            if path.exists():candidates.extend((path.name,dict(r)) for r in json.loads(path.read_text())['candidates'] if r['status']=='value_and_flags_qualified')
        if not candidates:continue
        p,d,protected,reach=decode_lite(source.read_bytes());roots=[p.OPTIONAL_HEADER.AddressOfEntryPoint]+[s.address for s in getattr(p,'DIRECTORY_ENTRY_EXPORT',type('Empty',(),{'symbols':[]})()).symbols if not s.forwarder];seen=set();todo=roots[:]
        while todo:
            pc=todo.pop()
            if pc in seen or pc not in d:continue
            seen.add(pc);todo.extend(nexts(d[pc]))
        rows=[]
        for passname,r in candidates:
            rooted=r['rva'] in seen;totals['direct_CFG_rooted' if rooted else 'code_identity_unproved']+=1
            rows.append(dict(rva=r['rva'],end_rva=r['end_rva'],identity=r['identity'],new_bytes=r['new_bytes'],direct_entry_export_CFG_rooted=rooted,relocation_pointer_root_alone_is_not_code_proof=True,installed=False))
        output.append(dict(module=source.name,source_sha256=core.sha(source.read_bytes()),qualified_before_code_identity_filter=len(candidates),positive_direct_CFG=sum(r['direct_entry_export_CFG_rooted'] for r in rows),rows=rows))
    report=dict(counts=dict(totals),modules=output,installed=0,limits='Direct CFG rooted is positive evidence only; unresolved computed/shared entries and final exception/layout proofs remain necessary. Lack of direct CFG evidence does not itself prove bytes are data. All candidates are withheld, including probable embedded tables.')
    (folder/'priority-code-evidence.json').write_text(json.dumps(report,indent=2)+'\n');print(report['counts'],flush=True)

if __name__=='__main__':main()
