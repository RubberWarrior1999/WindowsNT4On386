from v56_common import *
import shutil
p=ROOT/'native_fault_rom_v55.py';s=p.read_text()
s=s.replace('from v55_common import *','from v56_common import *').replace('from vm_preflight_v55 import require_idle','from vm_preflight_v56 import require_idle')
old="require_idle('native-fault-ROM');assert not LOCK.exists()and not deadline_reached();budget(8_000_000)"
new="assert read(OUT/'parent-resumption-verification.json')['full_stream_reconstruction_passed']; require_idle('native-fault-ROM');assert not LOCK.exists() and experiment_window_open();budget(8_000_000)"
assert old in s;s=s.replace(old,new)
s=s.replace('            launch(vm_dir=vm',"            require_idle('native-fault-immediate-prelaunch')\n            launch(vm_dir=vm").replace('v55-native-fault-ROM','v56-native-fault-ROM')
put(ROOT/'native_fault_rom_v56.py',s.encode())
s=(ROOT/'vm_preflight_v55.py').read_text().replace('from v55_common import *','from v56_common import *');put(ROOT/'vm_preflight_v56.py',s.encode())
s=(ROOT/'analyze_native_fault_v55.py').read_text().replace('from v55_common import *','from v56_common import *');put(ROOT/'analyze_native_fault_v56.py',s.encode())
put(OUT/'native-fault-ROM-plan.json',(ROOT/'performance-v55/native-fault-ROM-plan.json').read_bytes())
shutil.copytree(ROOT/'performance-v55/native-fault-ROM-template',OUT/'native-fault-ROM-template')
emit('native-fault-continuation-lineage.json',dict(parent_runner_sha256=sha(p),versioned_runner_sha256=sha(ROOT/'native_fault_rom_v56.py'),
    parent_ROM_plan_sha256=sha(ROOT/'performance-v55/native-fault-ROM-plan.json'),new_ROM_plan_sha256=sha(OUT/'native-fault-ROM-plan.json'),
    original_cases_and_ROM_unchanged=True,only_authorization_output_preflight_versioned=True,expired_runners_unchanged=True))
print('Diskless continuation prepared; original ROM and case criteria retained')
