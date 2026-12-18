"""Conservative per-byte ownership and reference census of retained NT4 helpers.

The map is an audit artifact, not permission to overwrite unproved code caves.
It accounts for both CPU routes and never equates padding with proven free space.
"""
from second_pass_v23 import *
import csv,hashlib
DEST=ROOT/'reserved-space-v24'

def run():
    DEST.mkdir(exist_ok=True);overlay=json.loads((SECOND/'overlay.json').read_text());reports=[];flat=[]
    paths=dict(META)
    for p in (ROOT/'kernel-386-v20').glob('*.static.json'):
        name=p.name.removesuffix('.static.json')
        if name=='win32k.sys':continue
        paths.setdefault(name,p)
    for key,path in paths.items():
        src=OUT/'source'/key
        if not src.exists():
            src=ROOT/'kernel-386-v20'/key
        assert src.exists(),src
        data=src.read_bytes();p=pefile.PE(data=data);m=json.loads(path.read_text());ops=m['operations'];windows=m['windows']
        starts=[w['trampoline_rva'] for w in windows]
        starts += [v for v in m.get('helpers',{}).values() if isinstance(v,int) and 0<v<p.OPTIONAL_HEADER.SizeOfImage]
        legacy=None
        if m['kernel']:
            legacy_path=ROOT/'kernel-386-v13'/(key+'.manifest.json')
            legacy=json.loads(legacy_path.read_text());starts.append(legacy['shim_rva'])
        if not starts:continue
        start=min(starts);end=p.OPTIONAL_HEADER.DATA_DIRECTORY[5].VirtualAddress
        assert start<end
        owner=['unclassified_reserved']*(end-start)
        labels=[set() for _ in owner]
        def mark(a,b,status,label):
            a=max(a,start);b=min(b,end)
            for r in range(a,b):owner[r-start]=status;labels[r-start].add(label)
        # Register the whole window before subdividing operation bodies.
        for w in windows:mark(w['trampoline_rva'],w['trampoline_rva']+w['trampoline_size'],'active_code','window/copy/fault-tail')
        legacy_allocations=[]
        if legacy:
            for stem,sizekey in [('shim','shim_size'),('cow_wrapper','cow_wrapper_size'),('vga_dispatch','vga_dispatch_size'),('cpu_guard','cpu_guard_allocated_size')]:
                loc='cpu_guard_ud_rva' if stem=='cpu_guard' else stem+'_rva'
                if loc in legacy:
                    a=legacy[loc];b=a+legacy[sizekey];legacy_allocations.append(dict(start_rva=a,end_rva=b,bytes=b-a,producer='kernel-386-v13',kind=stem))
                    # Full spans are producer-owned; instruction/data boundaries
                    # are refined by explicit registered roots below.
                    mark(a,b,'unclassified_reserved','legacy producer allocation; not certified padding')
            decoder=Cs(CS_ARCH_X86,CS_MODE_32);decoder.detail=True;decoder.skipdata=True
            low=legacy['shim_rva'];high=max(x['end_rva'] for x in legacy_allocations)
            instructions={i.address:i for i in decoder.disasm(p.get_data(low,high-low),low) if i.id}
            roots=[legacy[k] for k in ['shim_rva','cow_wrapper_rva','vga_dispatch_rva','cpu_guard_ud_rva','cpu_guard_cow_rva','cpu_detector_rva'] if k in legacy]
            seen=set();todo=list(roots)
            while todo:
                pc=todo.pop()
                if pc in seen or pc not in instructions:continue
                seen.add(pc);i=instructions[pc];mark(pc,pc+i.size,'shared_code','legacy compatibility entry reachable instruction; native/user-mode consumers retained')
                todo.extend(x for x in nexts(i) if low<=x<high)
        helper_starts=sorted({v for v in m.get('helpers',{}).values() if isinstance(v,int) and start<=v<end})
        for a in helper_starts:
            if not m['kernel']:
                mark(a,a+4,'shared_data','import address slot, not executable helper code');continue
            b=min([x for x in starts if x>a]+[end,a+4096])
            decoder=Cs(CS_ARCH_X86,CS_MODE_32);decoder.detail=True
            instructions={i.address:i for i in decoder.disasm(p.get_data(a,b-a),a)}
            seen=set();todo=[a]
            while todo:
                pc=todo.pop()
                if pc in seen or pc not in instructions or not a<=pc<b:continue
                seen.add(pc);i=instructions[pc];mark(pc,pc+i.size,'shared_code','reachable exported/shared helper instruction')
                todo.extend(x for x in nexts(i) if a<=x<b)
        rowset=[r for r in overlay['patch_records'] if r['module']==key]
        changed=set()
        for r in rowset:changed.update(range(r['rva'],r['end_rva']))
        items=[]
        for op in ops:
            a=op['stub_rva'];b=a+op['stub_size'];body=compatible(p,op)
            mark(a,body,'active_code','CPU selector retained on native route')
            mark(body,op['native_rva']-2,'active_code','386 compatible body')
            mark(op['native_rva']-2,b,'active_code','native restore/instruction')
            edits=[r for r in rowset if a<=r['rva']<b]
            items.append(dict(operation=op['operation'],source_rva=op['rva'],stub_rva=a,end_rva=b,selector_bytes=body-a,compatible_body_rva=body,native_rva=op['native_rva'],overlay_records=edits))
        baseline_owner=list(owner)
        # A second occupancy layer describes only the selected 386 prototype.
        # Native >=486 still owns its ORIGINAL on-disk selector/body bytes.
        optimized=next((x for x in overlay['modules'] if x['module']==key),None)
        reused_selector_bytes=set()
        if optimized:
            op_by_rva={x['source_rva']:x for x in items};active={x['rva']:x for x in optimized['operations']}
            paired_second={x['second_rva'] for x in overlay['pairs'] if x['module']==key}
            paired_first={x['first_rva']:x for x in overlay['pairs'] if x['module']==key}
            image=bytearray(data)
            for r in rowset:
                off=p.get_offset_from_rva(r['rva']);image[off:off+r['bytes']]=bytes.fromhex(r['replacement'])
            q=pefile.PE(data=image)
            for source,selected in active.items():
                op=op_by_rva[source];a=op['stub_rva'];body=op['compatible_body_rva']
                mark(a+5,body,'potentially_obsolete','386 selector interior bypassed; reference proof pending')
                if op['operation']!='bswap':continue
                mark(body,op['native_rva']-2,'potentially_obsolete','former BSWAP body; references/exception ownership pending')
                if source in paired_second:
                    mark(a,body,'potentially_obsolete','second BSWAP operation bypassed by pair; unknown entries remain quarantined');continue
                begin=selected['body_rva']
                if source in paired_first:finish=begin+paired_first[source]['body_size']
                else:
                    block=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(q.get_data(begin,op['end_rva']-begin),begin))
                    stop=next(i for i in block if i.mnemonic=='jmp');finish=stop.address+stop.size
                mark(begin,finish,'active_code','optimized BSWAP body placed in retained reserved space')
                reused_selector_bytes.update(range(max(begin,a),min(finish,body)))
        # Decode ALL executable sections for direct operands and indirect sites.
        md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;md.skipdata=True
        direct=[];indirect=[];absolute=[];relocs=[]
        for s in p.sections:
            if not s.Characteristics&0x20000000:continue
            for i in md.disasm(s.get_data(),s.VirtualAddress):
                if i.id==0:continue
                if i.mnemonic.startswith(('j','loop')) or i.mnemonic=='call':
                    if i.operands and i.operands[0].type==X86_OP_IMM:
                        t=i.operands[0].imm&0xffffffff
                        if start<=t<end:direct.append(dict(from_rva=i.address,to_rva=t,asm=i.mnemonic+' '+i.op_str))
                    else:indirect.append(dict(rva=i.address,asm=i.mnemonic+' '+i.op_str))
                for o in i.operands:
                    if o.type==X86_OP_IMM:
                        t=(o.imm-p.OPTIONAL_HEADER.ImageBase)&0xffffffff
                        if start<=t<end:absolute.append(dict(from_rva=i.address,to_rva=t,kind='absolute immediate'))
        for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]):
            for f in block.entries:
                if not f.type:continue
                t=int.from_bytes(p.get_data(f.rva,4),'little')-p.OPTIONAL_HEADER.ImageBase
                if start<=t<end:relocs.append(dict(from_rva=f.rva,to_rva=t,type=f.type))
        # Include unaligned RVA/VA literals in DATA and code. These are hints,
        # not a claim to resolve arbitrary computed or externally retained pointers.
        rawrefs=[]
        for off in range(len(data)-3):
            value=int.from_bytes(data[off:off+4],'little');t=value-p.OPTIONAL_HEADER.ImageBase
            if not start<=t<end and start<=value<end:t=value
            if start<=t<end:
                try:at=p.get_rva_from_offset(off)
                except Exception:continue
                rawrefs.append(dict(from_rva=at,to_rva=t))
        candidates=[]
        for op in items:
            a=op['stub_rva'];b=op['compatible_body_rva']
            if not op['overlay_records']:continue
            # Prefix bytes beyond the replacing E9 are dormant only in the
            # selected 386 overlay. They still belong to the native disk route.
            lo=a+5;hi=b
            if hi<=lo:continue
            refs=[r for r in direct+absolute+relocs+rawrefs if lo<=r['to_rva']<hi and not a<=r['from_rva']<op['end_rva']]
            candidates.append(dict(start_rva=lo,end_rva=hi,bytes=hi-lo,reason='selector interior potentially dormant after 386 initialization',known_external_references=refs,reusable=False,blocker='native CPU ownership and unresolved computed/exception references; requires profile-specific closed-world proof'))
        # Alignment runs are candidates, never unconditionally reusable holes.
        for s in p.sections:
            lo=max(start,s.VirtualAddress);hi=min(end,s.VirtualAddress+s.SizeOfRawData)
            at=lo
            while at<hi:
                value=p.get_data(at,1)
                if value not in [b'\0',b'\x90',b'\xcc']:at+=1;continue
                tail=at+1
                while tail<hi and p.get_data(tail,1)==value:tail+=1
                if tail-at>=4:
                    candidates.append(dict(start_rva=at,end_rva=tail,bytes=tail-at,reason='uniform padding-looking bytes '+value.hex(),reusable=False,blocker='pattern alone does not establish ownership or absence of references'))
                at=tail
        regions=[];at=start
        while at<end:
            status=owner[at-start];ls=labels[at-start];tail=at+1
            while tail<end and owner[tail-start]==status and labels[tail-start]==ls:tail+=1
            region=dict(module=key,start_rva=at,end_rva=tail,bytes=tail-at,status=status,labels=sorted(ls));regions.append(region);flat.append(region);at=tail
        counts=dict(collections.Counter(owner));assert sum(counts.values())==end-start
        report=dict(module=key,source=str(src),source_sha256=hashlib.sha256(data).hexdigest(),metadata=str(path),legacy_allocations=legacy_allocations,reserved_start_rva=start,reserved_end_rva=end,reserved_bytes=end-start,occupancy=counts,baseline_all_CPU_occupancy=dict(collections.Counter(baseline_owner)),occupancy_profile='386 selected prototype; native >=486 on-disk ownership retained separately',selector_bytes_reused_by_BSWAP_prototype=len(reused_selector_bytes),proven_free_bytes=0,regions=regions,operations=items,direct_references=direct,absolute_immediate_references=absolute,relocated_pointers=relocs,raw_RVA_VA_literals=rawrefs,indirect_control_transfers=indirect,potentially_obsolete_or_padding=candidates,overlay_changed_bytes=len(changed),all_indirect_references_proved=False,live_binary_modified=False)
        (DEST/(key+'.json')).write_text(json.dumps(report,indent=2)+'\n');reports.append({k:report[k] for k in ['module','source_sha256','reserved_bytes','occupancy','baseline_all_CPU_occupancy','selector_bytes_reused_by_BSWAP_prototype','proven_free_bytes','overlay_changed_bytes','all_indirect_references_proved']})
        print(key,report['reserved_bytes'],'reserved bytes;',len(candidates),'quarantined regions',flush=True)
    with (DEST/'occupancy.csv').open('w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=['module','start_rva','end_rva','bytes','status','labels']);writer.writeheader();writer.writerows(flat)
    (DEST/'summary.json').write_text(json.dumps(dict(modules=reports,reused_without_reference_proof=0,limits='Static census over generated metadata plus all decoded direct transfers, absolute immediates, HIGHLOW pointers and unaligned RVA/VA literals. Computed/external pointers and exception consumers are not assumed absent. Native >=486 ownership prevents global reclamation. No binary growth or new routine-sharing call is introduced by this audit.'),indent=2)+'\n')

if __name__=='__main__':run()
