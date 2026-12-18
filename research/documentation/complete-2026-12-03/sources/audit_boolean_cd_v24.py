"""Extend the bounded Boolean audit to every unique x86 PE in retained v22."""
from audit_boolean_v24 import *
import ctypes
import boolean_v24 as boolean_model

def main():
    # The original full-CD pass began with the basic generator. Keep resumed
    # modules on that same proposal policy; advanced patterns are a separate
    # explicitly labelled pass, rather than a moving mid-scan methodology.
    boolean_model.advanced_proposals=lambda instructions:[]
    directory=DEST/'full-cd';directory.mkdir(exist_ok=True)
    inventory=json.loads((OUT/'exhaustive/inventory.json').read_text());modules=inventory['modules'];assert len(modules)==1529
    cd=iso.pycdlib.PyCdlib();cd.open(str(SOURCE));fs=ctypes.WinDLL('setupapi').SetupDecompressOrCopyFileW;fs.argtypes=[ctypes.c_wchar_p,ctypes.c_wchar_p,ctypes.c_void_p];fs.restype=ctypes.c_uint
    counts=collections.Counter();done=[]
    for number,m in enumerate(modules,1):
        filename=m['sha256']+'-'+m['name'];target=directory/(filename+'.json')
        if target.exists():
            r=json.loads(target.read_text());assert r['sha256']==m['sha256']
        else:
            saved=OUT/'exhaustive/pe-candidates'/m.get('candidate_file',filename)
            if saved.exists():data=saved.read_bytes()
            else:
                data=iso.extract(cd,m['path'])
                if data[:4] in [b'MSCF',b'SZDD']:
                    (directory/'scratch.cab').write_bytes(data);status=fs(str(directory/'scratch.cab'),str(directory/'scratch.bin'),None);assert status==0,(m['path'],status);data=(directory/'scratch.bin').read_bytes()
            assert core.sha(data)==m['sha256']
            r=scan(filename,data);r.update(ISO_path=m['path'],ISO_aliases=m['aliases']);target.write_text(json.dumps(r,indent=2)+'\n')
        counts['modules']+=1;counts['attempted_windows']+=r['attempted_windows'];counts['qualified']+=sum(x['status']=='value_and_flags_qualified' for x in r['candidates']);counts['rejected']+=sum(x['status']=='rejected' for x in r['candidates'])
        done.append(dict(module=m['name'],sha256=m['sha256'],report=str(target),attempted=r['attempted_windows'],qualified=sum(x['status']=='value_and_flags_qualified' for x in r['candidates'])))
        if number%20==0:
            print(dict(counts),flush=True);(directory/'progress.json').write_text(json.dumps(dict(**counts,total_modules=1529,complete=False),indent=2)+'\n')
    cd.close();summary=dict(**counts,total_modules=1529,complete=True,installed=0,proposal_policy='basic-v1; advanced generator disabled for consistent resume',scope='all unique x86 PEs in the v22 full-CD inventory; register-only rooted windows <=5 instructions; code/data identity and computed entries remain release obligations',solver=z.get_version_string())
    (directory/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');(directory/'index.json').write_text(json.dumps(done,indent=2)+'\n');print(summary,flush=True)

if __name__=='__main__':main()
