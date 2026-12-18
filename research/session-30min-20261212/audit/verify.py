"""Verify source bindings and aggregate invariants, with three historical branch witnesses."""
from paths import *

def main():
    docs={k:read(DEST/(k+'.json')) for k in ['scan','taxonomy','paths','activation']}
    checked={}
    for item in docs.values():
        for name,h in item['hashes'].items():
            if name not in checked: checked[name]=sha(ROOT/name)
            assert checked[name]==h
    scan=docs['scan']; data=docs['taxonomy']; paths=docs['paths']; active=docs['activation']
    assert len(scan['modules'])==31
    assert sum(m['disk']['section_bytes'] for m in scan['modules'])==3121094
    assert sum(m['resident']['section_bytes'] for m in scan['modules'])==2594305
    assert Counter(r['binding']for r in scan['rows'])=={'equal':884,'absent/unresolved':75}
    assert {(r['module'],r['core_RVA'])for r in data['rows']}=={(r['module'],r['core_RVA'])for r in scan['rows']}
    for k,linear,cfg in [('disk',239,144),('resident',229,30)]:
        assert sum(bool(r[k] and r[k].get('linear'))for r in scan['rows'])==linear
        assert sum(bool(r[k] and r[k].get('boundary'))for r in scan['rows'])==cfg
    assert data['by_instruction']['bswap']=={'CMP-memory-vs-immediate':16,'inside-CALL-rel32':5,
        'historical-operation-native-copy':3,'inside-branch-displacement':1,'activation-early':1}
    nt=pe((ROOT/'performance-v44/sources/ntoskrnl.exe').read_bytes())
    assert nt.get_data(0xf41a4,4)==struct.pack('<I',0xbef0f) and nt.get_string_at_rva(0xbef0f)==b'FsRtlPrepareMdlWrite'
    for snap in paths['snapshots']:
        rows=sum([g['rows']for g in snap['providers'].values()],[])
        assert len(rows)==275 and Counter(r['status']for r in rows)=={'missing':8,'bounded fallback':185,'direct LOCK ADD':82}
        assert sum(r.get('profile_entries',0)for r in rows if r['status']=='bounded fallback')==184939
        assert sum(r.get('profile_entries',0)for r in rows if r['status']=='missing')==18
    assert len(active['predicted_NTOS_paths'])==148
    assert sum(r['guard_predicted_late'] for r in active['predicted_NTOS_paths'])==22
    assert sum(r['observed_helper_entries_v57']for p in active['providers'] if p['module']=='win32k.sys'
               for r in p['lock_table']['rows']if r['slot_moved'])==40482
    c=resident()
    def exact(a,code):
        v=bytes.fromhex(code)
        assert c.read(a,len(v))==v
    assert c.val(B+0x4b450)==0x200
    exact(B+0x1b59b,'f70550b414800400000074090f20e08982d8000000')
    exact(B+0x1b657,'f70550b414800400000074098b82d80000000f22e0')
    exact(B+0x43264,'0f20d80f22d8c30f20e0257fffffff0f22e00d800000000f22e0c3')
    assert c.read(c.val(0xffdff020)+0x19,1)==b'\x00'
    exact(0x800106c8,'9c5356fa0f20de8b0d20f0dfff807919007425b8010000000fa2f7c20020000074160f20e18bd181e17fffffff0f22e10f22de0f22e2eb030f22de5e5b9dc3')
    assert c.read(B+0x4fcc1,1)==b'\x00'
    assert next(x.address for x in nt.DIRECTORY_ENTRY_EXPORT.symbols if x.name==b'MmMapIoSpace')==0x1fb34
    assert op_at(c,B,0x1fb9e)[2:]==('call','0x1d9a4')
    exact(B+0x1d9a4,'558bec83ec44803dc1fc14800053570f8479010000')
    exact(B+0x1db32,'b8bb0000c05f5b8be55dc21000')
    for at,target in [(0x1db0b,0x534a2),(0x53b7e,0x53d20)]:
        assert op_at(c,B,at)[2:]==('call',hex(target))
    print('PASS',len(checked),'source bindings, 31 PE, 959 candidate offsets, two separate 275-site censuses and bounded v58 branch witnesses.')
if __name__=='__main__':main()

