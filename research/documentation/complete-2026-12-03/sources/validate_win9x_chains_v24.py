"""Independent full-folder CAB extraction, including unchanged logical chains.

Inputs are the retained r6 rebuilt media. No input CAB or ISO is modified.
Microsoft FDI follows real cabinet links; every member is compared by SHA256.
"""
from pathlib import Path
import sys,json,hashlib,struct,ast,collections,time
ROOT=Path(__file__).resolve().parent
MEDIA=ROOT.parent/'386-direct-kernel-lab/r6/media'
OUT=ROOT/'reserved-space-v24/cab-validation'
sys.path.insert(0,str(ROOT.parent/'386-cpu-identification-audit/iso-update'))
from microsoft_fdi import extract

def sha(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def main():
    OUT.mkdir(parents=True,exist_ok=True)
    # Load the pure parser only, never execute the producer's build side effects.
    source=(MEDIA/'build_cabinets.py').read_text();tree=ast.parse(source)
    fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='parse')
    env={'struct':struct};exec(compile(ast.Module(body=[fn],type_ignores=[]),str(MEDIA/'build_cabinets.py'),'exec'),env)
    oldparse=env['parse']
    def parse(path):
        r=oldparse(path)
        if r is not None:return r
        b=path.read_bytes();assert b[:4]==b'MSCF'
        flags=struct.unpack_from('<H',b,30)[0];assert flags&~7==0
        at=36;folder_reserve=0
        if flags&4:
            header_reserve,folder_reserve,data_reserve=struct.unpack_from('<HBB',b,at)
            at+=4+header_reserve
        links=[]
        for _ in range(2*bool(flags&1)+2*bool(flags&2)):
            end=b.index(0,at);links.append(b[at:end].decode('cp1252'));at=end+1
        folders=[]
        for i in range(struct.unpack_from('<H',b,26)[0]):
            off,count,typ=struct.unpack_from('<IHH',b,at+i*(8+folder_reserve));folders.append(dict(index=i,offset=off,type=typ))
        at=struct.unpack_from('<I',b,16)[0];entries=[]
        for _ in range(struct.unpack_from('<H',b,28)[0]):
            size,off,idx,date,clock,attr=struct.unpack_from('<II4H',b,at);end=b.index(0,at+16)
            entries.append(dict(name=b[at+16:end].decode('cp1252'),size=size,offset=off,folder=idx));at=end+1
        return dict(cab=path.name.upper(),path=path,folders=folders,entries=entries,links=links)
    patches=json.loads((MEDIA/'patches.json').read_text());systems=sys.argv[1:] or ['98fe','98se','me'];assert set(systems)<=set(['98fe','98se','me'])
    summaries=json.loads((OUT/'summary.json').read_text()) if sys.argv[1:] and (OUT/'summary.json').exists() else []
    summaries=[x for x in summaries if x['system'] not in systems]
    def node(row,e):
        i=e['folder']
        if i==0xfffd:i=0
        elif i==0xfffe:i=len(row['folders'])-1
        elif i==0xffff:
            assert len(row['folders'])==1;i=0
        return row['cab'],i
    for system in systems:
        oldroot=MEDIA/'baseline-main'/system;newroot=MEDIA/'cabs'/system/'validation'
        built=json.loads((MEDIA/'cabs'/system/'build.json').read_text())
        for b in built['builds']:
            assert sha(b['source'])==b['source_sha256']
            assert sha(b['output'])==b['output_sha256']==sha(newroot/b['cab'])
        rows={};unsupported=[];noncabs=[]
        for p in sorted(oldroot.glob('*.CAB')):
            raw=p.read_bytes()
            if raw[:4]!=b'MSCF':
                # Windows Me's CATALOG.CAB is DER PKCS#7 SignedData, despite
                # its extension. Check its full outer length and retain it
                # byte-identically; do not pass it off as a tested cabinet.
                assert p.name.upper()=='CATALOG.CAB' and raw[0]==0x30 and raw[1]&0x80,(system,p.name,'unknown non-CAB file')
                n=raw[1]&0x7f;assert 1<=n<=4 and int.from_bytes(raw[2:2+n],'big')+2+n==len(raw)
                assert bytes.fromhex('06092a864886f70d010702') in raw[:64]
                assert sha(p)==sha(newroot/p.name)
                noncabs.append(dict(name=p.name,format='DER PKCS#7 SignedData outer structure',bytes=len(raw),sha256=sha(p),preserved_exact=True,signature_trust_not_tested=True));continue
            r=parse(p)
            if r is None:unsupported.append(p.name);continue
            rows[r['cab']]=r
        assert not unsupported,('Unsupported CAB headers',system,unsupported)
        nxt={};prev={}
        for r in rows.values():
            if any(e['folder'] in [0xfffe,0xffff] for e in r['entries']):
                following=r['links'][-2].upper();assert following in rows
                a=(r['cab'],len(r['folders'])-1);b=(following,0)
                assert a not in nxt and b not in prev;nxt[a]=b;prev[b]=a
        nodes={(r['cab'],i) for r in rows.values() for i in range(len(r['folders']))}
        starts=sorted(nodes-set(prev));seen=set();reports=[];members=changed=0
        for index,start in enumerate(starts):
            chain=[start]
            while chain[-1] in nxt:
                assert nxt[chain[-1]] not in chain;chain.append(nxt[chain[-1]])
            assert not seen.intersection(chain);seen.update(chain)
            entries={}
            for cab,i in chain:
                for e in rows[cab]['entries']:
                    if node(rows[cab],e)==(cab,i):entries.setdefault((e['offset'],e['name'].lower()),{**e,'cab':cab})
            assert len(entries)==len({e['name'].lower() for e in entries.values()}),'Ambiguous duplicate filename within one logical folder chain'
            # One directory per chain avoids conflating same-named different files.
            folder=OUT/system/str(index);calls=[]
            for variant,root in [('original',oldroot),('rebuilt',newroot)]:
                dest=folder/variant;dest.mkdir(parents=True,exist_ok=True)
                for cab in dict.fromkeys(c for c,i in chain):
                    names=[e['name'] for e in entries.values() if e['cab']==cab]
                    if not names:continue
                    result=extract(root/cab,dest,names)
                    assert result['Microsoft_FDICopy_success'] and not result['callback_errors'],(system,index,variant,cab,result)
                    calls.append({k:result[k] for k in ['cab','cab_sha256','Microsoft_FDICopy_success','ERF','callback_errors']})
            checks=[]
            for e in entries.values():
                old=folder/'original'/e['name'];new=folder/'rebuilt'/e['name']
                assert old.is_file() and new.is_file(),(system,chain,e)
                patch=patches[system].get(e['name'].lower())
                if patch and patch.get('source_cabinets') and e['cab'].upper() not in patch['source_cabinets']:patch=None
                oldsha=sha(old);expected=sha(patch['path']) if patch else oldsha
                if patch:assert oldsha in patch['allowed_source_sha256']
                assert sha(new)==expected,(system,chain,e['name'])
                checks.append(dict(name=e['name'],original_sha256=oldsha,output_sha256=expected,patched=bool(patch),exact=True))
                # Outputs belong exclusively to this verification; retain hashes.
                assert OUT.resolve() in old.resolve().parents and OUT.resolve() in new.resolve().parents
                old.unlink();new.unlink();members+=1;changed+=bool(patch)
            reports.append(dict(chain=chain,members=checks,FDI_calls=calls))
            if index%10==0:print(system,index+1,'logical chains',members,'members exact',flush=True)
        assert seen==nodes
        summary=dict(system=system,complete_CAB_set=len(rows),non_CAB_files_preserved=noncabs,logical_folder_chains=len(reports),all_folder_nodes=len(nodes),members_compared=members,changed_member_instances=changed,rebuilt_CABs=len(built['builds']),passed=True,all_logical_chains_extracted=True,source_build_hashes_verified=True,original_media_changed=False,Setup_installation_tested=False)
        (OUT/(system+'.json')).write_text(json.dumps(dict(summary=summary,chains=reports),indent=2)+'\n')
        summaries.append(summary);(OUT/'summary.json').write_text(json.dumps(summaries,indent=2)+'\n');print(summary,flush=True)

if __name__=='__main__':main()
