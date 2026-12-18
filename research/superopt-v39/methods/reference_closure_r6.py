"""Expand the known reference graph, but never equate a scan with closed indirects."""
from common import *
import pefile,capstone,struct,bisect,collections
P=R/'native-restoration-r6'

def main():
    data=json.loads((P/'reserved-span.json').read_text());modules={r['module']:r for r in data['rows']};old=json.loads((R/'cx8-priority-r5/release-audit.json').read_text());groups=collections.defaultdict(list)
    for r in old['rows']:groups[r['module']].append(r)
    out=[];md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
    for name,regs in groups.items():
        m=modules[name];artifact=m.get('experimental');path=Path(artifact['output'] if artifact else m['source']);raw=path.read_bytes();pe=pefile.PE(data=raw,fast_load=True);spans=sorted((r['start'],r['end'],i) for i,r in enumerate(regs));starts=[a for a,b,i in spans]
        def owner(at):
            x=bisect.bisect_right(starts,at)-1
            return spans[x][2] if x>=0 and at<spans[x][1] else None
        incoming=collections.defaultdict(list);indirect=[];decoded=0
        # Linear scan is lead generation only; .a386u also has relocation data.
        for s in pe.sections:
            if not s.Characteristics&0x20000000 and not s.Name.startswith(b'.a386'):continue
            for i in md.disasm(s.get_data(),s.VirtualAddress):
                decoded+=1
                if i.mnemonic.startswith(('j','call','loop')) and len(i.operands)==1:
                    op=i.operands[0]
                    if op.type==capstone.CS_OP_IMM:
                        dest=owner(op.imm)
                        if dest is not None:incoming[dest].append(dict(source=i.address,target=op.imm,source_region=owner(i.address),type='direct-disassembly-lead'))
                    else:indirect.append(i.address)
        literals=collections.defaultdict(list)
        for residue in range(4):
            count=(len(raw)-residue)//4
            for index,(v,) in enumerate(struct.iter_unpack('<I',raw[residue:residue+count*4])):
                for value,kind in [(v,'RVA'),(v-pe.OPTIONAL_HEADER.ImageBase,'VA')]:
                    dest=owner(value)
                    if dest is not None and len(literals[dest])<80:
                        off=residue+index*4
                        try:source_rva=pe.get_rva_from_offset(off)
                        except pefile.PEFormatError:source_rva=None
                        literals[dest].append(dict(file_offset=off,value=v,kind=kind,source_region=owner(source_rva) if source_rva is not None else None))
        pe.parse_data_directories(directories=[0,5,9]);exports=collections.defaultdict(list)
        for e in getattr(getattr(pe,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]):
            dest=owner(e.address)
            if dest is not None:exports[dest].append(dict(ordinal=e.ordinal,name=str(e.name)))
        # Propagate live region references to fixed point in this *known* graph.
        live={i for i in range(len(regs)) if any(e['source_region'] is None for e in incoming[i]) or any(e['source_region'] is None for e in literals[i]) or exports[i]}
        change=True
        while change:
            before=set(live)
            for i in range(len(regs)):
                if any(e['source_region'] in live for e in incoming[i]+literals[i]):live.add(i)
            change=live!=before
        for i,r in enumerate(regs):
            out.append(dict(module=name,start=r['start'],end=r['end'],bytes=r['end']-r['start'],source_sha256=m['source_sha256'],post_rewrite_sha256=sha(path),restoration_materialized=bool(artifact),known_direct_incoming=incoming[i],literal_leads=literals[i],exports=exports[i],known_graph_reachable=i in live,scan_indirect_count=len(indirect),scan_decoded=decoded,
                all_references_closed=False,certified_bytes=0,blockers=['Unresolved indirect computation/external callers','Linear disassembly cannot establish complete executable coverage','TLS/SEH/unwind/shared data and arbitrary computed pointers not fully closed','CPU loader publication and identity guards not integrated']))
        print('REFERENCES',name,'known-graph isolated',len(regs)-len(live),flush=True)
    save(P/'reference-closure.json',dict(rows=out,nominal_bytes=149175,known_graph_isolated_bytes=sum(r['bytes'] for r in out if not r['known_graph_reachable']),certified_capacity=0,reused_bytes=0,selection_credit=0,scope='Expanded post-rewrite graph and SCC-style fixed point; not a proof of absence of all indirect references'))
if __name__=='__main__':main()
