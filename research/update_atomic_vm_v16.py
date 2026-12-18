"""Offline refresh of only the two owned user DLL chains in v16 test copies."""
from pathlib import Path
import sys
from promote_static_v14 import exclusive
ROOT=Path(__file__).resolve().parent
if __name__=='__main__':
    assert sys.argv[1] in ['static-v16-386','static-v16-native486']
    exclusive(ROOT/'vm'/sys.argv[1]/'disk-386-v16.img')
    text=(ROOT/'update_static_test_v14.py').read_text().replace('v14','v16')
    text=text.replace('from prepare_static_vm_v16 import digest,merged','from prepare_static_vm_v14 import digest,merged')
    text=text.replace("payload_root=ROOT/'kernel-386-v16'","payload_root=ROOT/'kernel-386-v16/user'")
    text=text.replace("suffix='.user.json' if (payload_root/(name+'.user.json')).exists() else '.static.json'","suffix='.atomic.json'")
    text=text.replace('disk-386-v13.img','disk-386-v15.img').replace('definitive_v13_unchanged','definitive_v15_unchanged')
    exec(compile(text,str(ROOT/'update_static_test_v14.py')+' (v16 adaptation)','exec'),{'__file__':str(__file__),'__name__':'__main__'})
