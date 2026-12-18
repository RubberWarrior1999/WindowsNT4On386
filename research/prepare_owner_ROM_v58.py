"""Versioned synthetic fixture extends unexecuted legacy diagnostics, never a sealed run."""
from v58_common import *
import subprocess

def main():
    original=ROOT/'identity_diag_ROM_v58.py';source=original.read_text().replace('MDL-identity','MDL-owner')
    anchor="reasons=[0,3,4,5,6,7,9,10,11,14,15,17,26,27];cases=[]";assert source.count(anchor)==1
    source=source.replace(anchor,"reasons=[0,3,4,5,6,7,9,10,11,14,15,17,26,27,117,108,110];cases=[]")
    anchor='mov dword ptr [0x620080],100;mov dword ptr [0x620084],0;mov dword ptr [0x6101b0],200;mov dword ptr [0x6101b4],0;'
    assert source.count(anchor)==1
    source=source.replace(anchor,anchor+'\n        mov dword ptr [0x330c0],0x630003;mov dword ptr [0x61022c],0x80020000;\n        mov dword ptr [0x630000],3;mov dword ptr [0x630094],2;mov dword ptr [0x630080],100;mov dword ptr [0x630084],0;')
    anchor="        code+=f'mov eax,cr3;mov cr3,eax;mov ebx,{index};mov eax,{reason};call 0x14000;inc dword ptr [0x80004];'"
    assert source.count(anchor)==1
    source=source.replace(anchor,"""        elif reason==117:code+='mov dword ptr [0x620094],8;mov dword ptr [0x620080],300;mov dword ptr [0x61022c],0x80030000;'
        elif reason==108:code+='mov dword ptr [0x61022c],0x1234;'
        elif reason==110:code+='mov dword ptr [0x61022c],0x80030000;mov dword ptr [0x630094],3;'
        reported_reason=17 if reason==117 else 0 if reason in [108,110]else reason
        code+=f'mov eax,cr3;mov cr3,eax;mov ebx,{index};mov eax,{reported_reason};call 0x14000;inc dword ptr [0x80004];'""")
    anchor='cases.append(dict(id=index,expected_reason=reason,qualified_status=int(reason==0)))';assert source.count(anchor)==1
    source=source.replace(anchor,"""owner_status=int(reason in [0,117])
        owner_reason={0:0,3:1,4:2,5:3,6:3,7:3,9:4,10:4,11:4,14:6,15:6,17:10,26:12,27:12,117:0,108:8,110:10}[reason]
        cases.append(dict(id=index,case_kind=reason,expected_reason=reported_reason,qualified_status=int(reported_reason==0),
            owner_expected_status=owner_status,owner_expected_reason=owner_reason,
            expected_legacy_relation=1 if reason==0 else 0 if reason in [108,110]else 2))""")
    source=source.replace('Identity native fixture prepared14known CPL0 cases; host fixture covers all27failure reasons','Owner native fixture prepared17known CPL0 cases,including valid APC attachment and invalid owner controls')
    path=ROOT/'identity_owner_ROM_v58.py';compile(source,str(path),'exec');put(path,source.encode())
    emit('MDL-owner/native-fixture-source-provenance.json',dict(time_UTC=utcnow(),parent_source_sha256=sha(original),new_source_sha256=sha(path),
        prior_legacy_fixture_unexecuted=True,owner_field_from_NT4_native_byte_binding=True,no_coordinator_started=True))
    r=subprocess.run([sys.executable,'-B',str(path),'build'],cwd=ROOT,capture_output=True);put(OUT/'MDL-owner/prepare-native-fixture.txt',r.stdout+r.stderr)
    assert r.returncode==0,(r.stdout+r.stderr).decode(errors='replace')[-2400:]
    print('Separate owner native fixture prepared17cases; no prior fixture executed or replayed',flush=True)

if __name__=='__main__':main()
