"""Bounded whole-window affine catalog and extended watched-site inventory."""
from superopt_v34 import *
from arithmetic_lite_v23 import decode_lite
from safety_superopt_v33 import relocation_plan,diagnostic_gate
FACTORS={6,12,14,20,24,40,76,384}
def main():
    if '--reuse-queue' in sys.argv:
        queue=json.loads((DEST/'queue.json').read_text())
        for r in queue:assert core.sha((ROOT/'arithmetic-v23/source'/r['module']).read_bytes())==r['source_sha256']
        return solve_queue(queue)
    prior=json.loads((ROOT/'superopt-v33/transfer-candidates.json').read_text());queue=[];seen=set();sites=[]
    for row in prior:
        if row['family']=='mov-imul' and any(i.mnemonic=='imul' and i.operands[-1].type==X86_OP_IMM and i.operands[-1].imm in FACTORS for i in instructions(bytes.fromhex(row['old']))):
            queue.append(dict(row,scope='v33 catalog window',incumbents=[a['new'] for a in row['alternatives']]));seen.add((row['module'],row['location']))
    inventory=[]
    for path in sorted((ROOT/'arithmetic-v23/source').iterdir()):
        if not path.is_file():continue
        data=path.read_bytes();pe,d,protected,reach=decode_lite(data);ends={a+n:a for a,(n,_,_) in d.ins.items()};counts=collections.Counter();selected=collections.Counter()
        for at,(size,mn,op) in sorted(d.ins.items()):
            if mn!='imul':continue
            i=d[at]
            if len(i.operands)!=3 or i.operands[-1].type!=X86_OP_IMM or i.operands[-1].imm not in FACTORS:continue
            k=i.operands[-1].imm;counts[k]+=1;start=at
            if at not in protected and at in ends:
                prev=d[ends[at]]
                if prev.mnemonic=='mov' and len(prev.operands)==2 and all(o.type==X86_OP_REG for o in prev.operands) and prev.operands[0].reg==i.operands[0].reg==i.operands[1].reg:start=prev.address
            body=data[pe.get_offset_from_rva(start):pe.get_offset_from_rva(at)+size];pc=at+size
            for _ in range(7):
                if pc not in d or pc in protected:break
                item=d[pc]
                try:pure(bytes(item.bytes))
                except (ValueError,z.Z3Exception):break
                body+=bytes(item.bytes);pc+=item.size
                if item.mnemonic in ['cmp','test']:break
            try:pure(body)
            except (ValueError,z.Z3Exception):continue
            row=dict(module=path.name,location=start,target_rva=at,multiplier=k,old=body.hex(),source_sha256=core.sha(data),source=str(path),
                rooted_decode_evidence=all(start+x.address in reach for x in instructions(body)),references_certified=False,installed=False,default_mode=32)
            sites.append(row)
            # Catalog all opportunities for profiling; spend initial synthesis
            # only on a bounded diverse set and retained v33 sites.
            if (path.name,start) not in seen and selected[k]<1:
                queue.append(dict(row,scope='additional first-per-module/multiplier pure window',incumbents=[]));seen.add((path.name,start));selected[k]+=1
        inventory.append(dict(module=path.name,immediate_multiply_counts=dict(counts),new_windows=dict(selected)))
    queue.sort(key=lambda r:(0 if r['module']=='gdi32.dll' and r['location']==0x16d32 else 1 if r['scope']=='v33 catalog window' else 2,r['module'],r['location']))
    (DEST/'inventory.json').write_text(json.dumps(dict(modules=inventory,sites=sites,initial_queue=len(queue),all_matches_are_not_proven_code=True,search_bounded=True),indent=2)+'\n');(DEST/'queue.json').write_text(json.dumps(queue,indent=2)+'\n')
    solve_queue(queue)

def solve_queue(queue):
    output=[]
    for n,r in enumerate(queue):
        print('Whole affine',n+1,len(queue),r['module'],hex(r['location']),flush=True)
        old=bytes.fromhex(r['old']);inc=[bytes.fromhex(x) for x in r['incumbents']]
        if r['module']=='gdi32.dll' and r['location']==0x16d32:
            proposed=assemble('lea eax,[edi+edi*4];mov edx,esi;lea eax,[esi+eax*8];cmp esi,eax',32)
            assert len(old)==11 and len(proposed)==10;inc.append(proposed)
            # Also retain the original encodings of the saved copy and CMP.
            inc.append(assemble('lea eax,[edi+edi*4]',32)+old[5:7]+assemble('lea eax,[esi+eax*8]',32)+old[-2:])
        result=synthesize34(old,incumbents=inc);row=dict(r);row.update(result)
        source=ROOT/'arithmetic-v23/source'/r['module'];pe=pefile.PE(str(source))
        regions=next(x['protected_regions'] for x in json.loads((ROOT/'superopt-v33/diagnostic-map.json').read_text())['modules'] if x['module']==r['module'])
        row['diagnostic_guard']=diagnostic_gate(r['location'],r['location']+len(old),regions)
        for a in row['alternatives']:a['loader_analysis']=relocation_plan(pe,r['location'],old,bytes.fromhex(a['new']))
        output.append(row);(DEST/'candidates.json').write_text(json.dumps(output,indent=2)+'\n')
        print('Proved',len(result['alternatives']),'rejected',len(result['rejected']),flush=True)
    gdi=next(r for r in output if r['module']=='gdi32.dll' and r['location']==0x16d32)
    assert any(a['new']==assemble('lea eax,[edi+edi*4];mov edx,esi;lea eax,[esi+eax*8];cmp esi,eax',32).hex() for a in gdi['alternatives'])
if __name__=='__main__':main()
