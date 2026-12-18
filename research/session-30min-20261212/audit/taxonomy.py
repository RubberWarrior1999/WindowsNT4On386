"""Explain false positives without promoting a linear decoding to a proof of reachability."""
from paths import *
from scan import sections
from bisect import bisect_right
from collections import Counter,defaultdict
from capstone.x86_const import X86_OP_IMM

def linear_contexts(im,cores):
    hits={}
    md.skipdata=True
    for z,u,s in sections(im):
        pending=sorted(a for a in cores if z<=a<u)
        if not pending:continue
        i=0
        for a,n,m,o in md.disasm_lite(im.get_data(z,u-z),z):
            while i<len(pending) and pending[i]<a+n:
                assert a<=pending[i]
                hits[pending[i]]=dict(at=a,m=m,asm=(m+' '+o).strip(),bytes=im.get_data(a,n).hex())
                i+=1
            if i==len(pending):break
    md.skipdata=False
    return hits

def metadata(im,name):
    ranges=[]
    if name=='ntoskrnl.exe':
        e=im.DIRECTORY_ENTRY_EXPORT.struct
        for u,n,what in [(e.AddressOfFunctions,e.NumberOfFunctions*4,'export-functions'),(e.AddressOfNames,e.NumberOfNames*4,'export-names'),(e.AddressOfNameOrdinals,e.NumberOfNames*2,'export-ordinals')]:
            ranges.append((u,u+n,what))
        t=0xf41a4
        assert e.AddressOfNames<=t<e.AddressOfNames+e.NumberOfNames*4 and (t-e.AddressOfNames)%4==0
        target=int.from_bytes(im.get_data(t,4),'little')
        assert im.get_data(t,3)==bytes.fromhex('0fef0b')
        export=im.get_string_at_rva(target)
        assert export in {z.name for z in im.DIRECTORY_ENTRY_EXPORT.symbols}
        print('False PXOR resolves to',hex(target),export)
    for a in read(DEST/'activation.json')['providers']:
        if a['module']!=name:continue
        for block in ('early','late'):
            if block in a:
                for r in a[block]['targets']:
                    u=r['record_RVA']
                    ranges.append((u,u+24,'activation-'+block))
    return ranges

def classify(x,native,a,im,linear,meta):
    op=x['disk']['op'];info=x['disk']
    if a in native:
        assert info.get('linear') and native[a][1]==op
        return 'historical-operation-native-copy',hex(native[a][0])
    for u,v,what in meta:
        if u<=a<v:return what,hex(u)
    if info.get('linear'):
        return 'other-linear-boundary',info['linear']['asm']
    # For this class the 0F sequence appears as a comparison constant. Demand an
    # actual CMP boundary in the linear sweep and verify immediate offset and size.
    ctx=linear[a]
    if ctx['m']=='cmp' and 'ptr [esi],' in ctx['asm']:
        detail=Cs(CS_ARCH_X86,CS_MODE_32);detail.detail=True
        ins=next(detail.disasm(bytes.fromhex(ctx['bytes']),ctx['at']))
        if ins.operands[-1].type==X86_OP_IMM:
            u=ctx['at']+ins.imm_offset
            if u<=a and a+2<=u+ins.imm_size:
                return 'CMP-memory-vs-immediate',ctx
    if ctx['m']=='call' and ctx['at']+1==a and ctx['bytes'].startswith('e8'):
        return 'inside-CALL-rel32',ctx
    if ctx['m'].startswith('j') and ctx['at']<a and ctx['at']+len(bytes.fromhex(ctx['bytes']))>=a+2:
        return 'inside-branch-displacement',ctx
    if ctx['at']<a:
        return ('inside-other-rooted-instruction' if info.get('inside') else 'inside-other-linear-instruction'),ctx
    return 'unresolved',ctx

def main():
    d=read(SCAN);by=defaultdict(list)
    for x in d['rows']:by[x['module']].append(x)
    output_rows=[];totals=Counter();families=defaultdict(Counter)
    for p,im in providers(set(by)):
        name=p['module'];m=by[name];assert m
        native={}
        if name in MODULES:
            h=read(HIST[name])
            for operation in h['operations']:
                pos=operation['native_rva']
                core=pos+im.get_data(pos,8).index(b'\x0f')
                native[core]=(operation['rva'],operation['operation'])
        meta=metadata(im,name)
        contexts=linear_contexts(im,[r['core_RVA'] for r in m])
        for x in m:
            a=x['core_RVA'];op=x['disk']['op']
            reason,evidence=classify(x,native,a,im,contexts,meta)
            totals[reason]+=1;families[op][reason]+=1
            output_rows.append(dict(module=name,core_RVA=a,opcode=op,reason=reason,detail=evidence,
                anchored_by_direct_CFG_inside=bool(x['disk'].get('inside')),hardware_present=x['binding']=='equal'))
    assert len(output_rows)==len(d['rows'])==959 and totals['historical-operation-native-copy']==192
    print(totals)
    for op in ['xadd','cmpxchg','bswap','cmpxchg8b','invlpg','pxor']:print(op,families[op])
    output('taxonomy.json',dict(summary=dict(totals),by_instruction={k:dict(v)for k,v in families.items()},rows=output_rows,
        hashes={str(p.relative_to(ROOT)):sha(p) for p in [SCAN,DEST/'taxonomy.py',DEST/'activation.json',*HIST.values()]},
        interpretation='Labels for the local disassembly and typed metadata, not a guarantee against alternate entries. Other linear boundaries are candidates until independent control-flow analysis. An inside label is evidence of containment, not proof no alternate execution exists.'))
if __name__=='__main__':main()

