"""Link prior exact-image counts and CX8 gates. Do not convert bucket presence to hits."""
from edition import *
from capstone import Cs,CS_MODE_32,CS_ARCH_X86
def main():
    guard('profile-and-feature-selection',120)
    tab=read(D/'dll.json');mods={m['path'].rsplit('/',1)[-1].lower():m for m in tab['rows']}
    sites=read(ROOT/'atomic-ras-v42/qualified-user-sites.json')['sites']
    confirmed=[];old_mismatches=[]
    for old in sites:
        nm=old['module'];a=old['rva']
        if nm not in mods:continue
        m=mods[nm]
        if m['sha256']!=old['source_sha256']:old_mismatches.append((nm,a));continue
        core=a+bytes.fromhex(old['bytes']).index(b'\x0f')
        s=next((z for z in m['sites'] if z['core']==core),None)
        confirmed.append(dict(module=nm,rva=a,old_bytes=old['bytes'],old=old['status'],new=s['class_'] if s else 'missing'))
    freq=read(ROOT/'performance-v55/historical-active-user-frequency.json')
    p=ROOT/freq['source_analysis'];assert sha(p)==freq['source_analysis_sha256']
    case=next(x for x in read(p)['results'] if x['case']==freq['cohorts'][0]['case'])
    assert case['status']=='QUALIFIED_NEW_EXPERIMENT' and all(case['checks'].values())
    counts=collections.defaultdict(collections.Counter);unbound=[]
    for x in case['profile']['rows']:
        if x['cpl']!=3:continue
        nm=x['module'];r=x.get('rva')
        if nm not in mods or not x.get('source_image') or x['source_image']['sha256']!=mods[nm]['sha256']:
            unbound.append([nm,r,x['attempts'],x['UD']]);continue
        m=mods[nm];s=next((v for v in m['sites'] if v['start']==r),None)
        if not s:unbound.append([nm,r,x['attempts'],x['UD']]);continue
        prefix=bytes.fromhex(s['preceding'])[-(s['core']-r):] if r<s['core']else b''
        assert (prefix+bytes.fromhex(s['core_bytes'])).hex().startswith(x['bytes'])
        k=(nm,hex(r),x['phase_name'])
        counts[k].update(dict(attempts=x['attempts'],UD=x['UD'],rows=1))
    phase=[dict(module=k[0],rva=k[1],phase=k[2],**x)for k,x in counts.items()]
    ntdll=REF/'sources/ntdll.dll';assert sha(ntdll)==mods['ntdll.dll']['sha256']
    im=pe(ntdll.read_bytes());md=Cs(CS_ARCH_X86,CS_MODE_32)
    gates=[(0x2f4bc,0x2f4cb,0x2f4d2,0x375dc,0x375f4,0x2f4fe),(0x2f540,0x2f54f,0x2f566,0x37600,0x37616,0x2f58e)]
    views=[]
    for folder in [PARENT/'atomic-kernel-TF386-r1',ROOT/'performance-v57/context-domain-profile386-r1']:
        f=folder/'reports/run';meta=read(f/'result.json')
        c=Resident.__new__(Resident);c.data=(f/'guest-ram.bin').read_bytes()
        assert digest(c.data)==meta['ram_sha256']
        for mod in meta['all_process_modules']:
            if mod['module'].lower()!='ntdll.dll':continue
            base=mod['base'];cr3=mod['CR3']
            assert base==im.OPTIONAL_HEADER.ImageBase and mod['SizeOfImage']==im.OPTIONAL_HEADER.SizeOfImage
            def get(a,n):
                try:return c.read(a,n,cr3).hex()
                except (ValueError,struct.error):return None
            flag=get(0x7ffe0276,1)
            for a,br,call,target,cas,skip in gates:
                assert im.get_data(a,7)==bytes.fromhex('ba7602fe7f33c9')
                code=list(md.disasm(im.get_data(a,call+5-a),a))
                assert [i.op_str for i in code if i.address==br and i.mnemonic=='je']==[hex(skip)]
                assert [i.op_str for i in code if i.address==call and i.mnemonic=='call']==[hex(target)]
                assert 'cmp byte ptr [edx], cl' in [i.mnemonic+' '+i.op_str for i in code]
                assert im.get_data(cas,5)==bytes.fromhex('f00fc74d00')
                def match(at,n):
                    value=get(base+at,n)
                    return value==im.get_data(at,n).hex() if value is not None else None
                prefix=match(a,call+5-a)
                views.append(dict(source=folder.name,ram=meta['ram_sha256'],process=mod['process'],cr3=cr3,site=hex(cas),flag=flag,branch=hex(br),skip=hex(skip),source_match=prefix,callee_match=match(target,cas+5-target),skip_match=match(skip,8),predicted_skip=bool(prefix and flag=='00')))
    emit('user-coverage.json',dict(time=utcnow(),checker=sha(Path(__file__)),census=sha(D/'dll.json'),history=sha(p),history_case=case['case'],reconciled=confirmed,not_matched=old_mismatches,phase=phase,unbound=unbound,gates=views,limits='CPL3 historical snapshots and short opcode samples; no universal lifetime or allocation identity. Zero shared byte predicts JE only if reached from these entries. No counter for a pruned path.'))
    print('catalog',len(confirmed),collections.Counter(x['new']for x in confirmed),'stale',len(old_mismatches),'gates',collections.Counter((x['source_match'],x['flag'],x['predicted_skip'])for x in views))
    for k in sorted(set((x['module'],x['rva'])for x in phase)):
        z=[x for x in phase if (x['module'],x['rva'])==k]
        print(k,sum(x['UD']for x in z),sum(x['UD']for x in z if not x['phase'].startswith('DIAGNOSTIC_BENCHMARK')))
if __name__=='__main__':main()
