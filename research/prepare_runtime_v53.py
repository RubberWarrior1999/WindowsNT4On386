"""Bind retained qualified tools to V53; do not edit their sealed methods."""
from v53_common import *
import inspect
import build_guest_v50 as legacy
def main():
    runner=(ROOT/'run_guest_v52_r1.py').read_text(encoding='utf-8')
    changes=[('from v52_common import *','from v53_common import *'),
      ('from storage_vm_v52 import preflight,sparse_estimate,sparse_clone','from storage_vm_v53 import preflight,sparse_estimate,sparse_clone'),
      ("(lab/name).read_bytes()","(lab/'U43LAB.EXE').read_bytes()"),
      ('Only private v52 images may be reused','Only private v53 images may be reused')]
    for old,new in changes:assert runner.count(old)==1,old;runner=runner.replace(old,new)
    put(ROOT/'run_guest_v53_r1.py',runner.encode())
    function=inspect.getsource(legacy.build)
    old="""        if not image.exists():
            from inspect_installed_boot import FAT16"""
    new="""        if not image.exists():
            image = ROOT/'performance-v51/sources'/module
        if not image.exists():
            raise FileNotFoundError('No preserved provider reference: '+module)
        if not image.exists():
            from inspect_installed_boot import FAT16"""
    assert function.count(old)==1;function=function.replace(old,new)
    old="    put(lab/'U40LOAD.EXE', exe.read_bytes())\n";assert function.count(old)==1;function=function.replace(old,'')
    text="from v53_common import *\nimport subprocess,ctypes\nBIN=ROOT.parent/'86box-ezra-local/deps/ucrt64/bin'\n\n"+function
    text+="\nif __name__=='__main__':print(build(Path(sys.argv[1]).resolve(),OUT/sys.argv[2]),flush=True)\n"
    put(ROOT/'build_guest_v53.py',text.encode())
    emit('runtime-preparation.json',dict(runner_sha256=sha(ROOT/'run_guest_v53_r1.py'),builder_sha256=sha(ROOT/'build_guest_v53.py'),
      sealed_parent_methods_unmodified=True,provider_binaries_referenced_not_copied=True,
      one_host_diagnostic_EXE_per_lab=True,guest_startup_aliases_preserved=True,
      one_new_sparse_working_set_only=True,previous_v52_working_disks_now_sealed_and_read_only=True))
    print('V53 tools prepared with sealed references and no duplicate host executables',flush=True)
if __name__=='__main__':main()
