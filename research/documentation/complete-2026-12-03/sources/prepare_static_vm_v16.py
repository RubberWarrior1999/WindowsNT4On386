"""Use the validated FAT clone installer for the two v16 user DLL changes."""
from pathlib import Path
ROOT=Path(__file__).resolve().parent
if __name__=='__main__':
    text=(ROOT/'prepare_static_vm_v15.py').read_text()
    text=text.replace('v15','v16')
    # The installer utility dependency and unchanged QUARTZ/native metadata
    # must refer to the previous release, v15; only its utility stays v14.
    text=text.replace("ROOT/'kernel-386-v14'","ROOT/'kernel-386-v15'")
    text=text.replace("ROOT/'kernel-386-v14/user'","ROOT/'kernel-386-v15/user'")
    text=text.replace("source=ACTIVE/'disk-386-v14.img'","source=ACTIVE/'disk-386-v15.img'")
    text=text.replace("hdd_02_fn = disk-386-v14.img","hdd_02_fn = disk-386-v15.img")
    text=text.replace("    paths={m['guest_path']", "    for path in sorted((OUT/'user').glob('*.atomic.json')):\n        m=json.loads(path.read_text());payloads.append((m,OUT/'user'/m['name'],None))\n    paths={m['guest_path']")
    text=text.replace("oldm=json.loads(oldmeta.read_text())", "oldm=json.loads(oldmeta.read_text()) if oldmeta else {'output_sha256':m['source_sha256']}")
    text=text.replace('assert len(entries)==4','assert len(entries)==2')
    text=text.replace('active_v14_unchanged','active_v15_unchanged')
    # Sources retained for retired false positives are intentionally v14.
    assert "ROOT/'kernel-386-v14/user-source'" in text
    exec(compile(text,str(ROOT/'prepare_static_vm_v15.py')+' (v16 adaptation)','exec'),{'__file__':str(__file__),'__name__':'__main__'})
