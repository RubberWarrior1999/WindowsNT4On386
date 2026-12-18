"""Exercise the added MP DLL/SYS variants without touching the active VM."""
from pathlib import Path
import json, shutil, hashlib
import test_static_386_v14 as static
import test_cas_v20 as cas
from test_cpu_family_v13 import PROFILES
from make_fast_cas_iso import WORK, PAYLOAD, unlocked


def main():
    folder = WORK/'mp-modules'
    for name in ['ntoskrnl.exe', 'ntoskrnl.exe.static.json']:
        shutil.copyfile(PAYLOAD/name, folder/name)
    (folder/'user').mkdir(exist_ok=True)
    mp_kernel32 = (WORK/'variants/kernel32-mp.dll').read_bytes()
    shutil.copyfile(WORK/'variants/kernel32-mp.dll', folder/'user/kernel32.dll')
    assert unlocked(mp_kernel32) == (PAYLOAD/'user/kernel32.dll').read_bytes()
    static.OUT = folder
    m = json.loads((folder/'win32k.sys.static.json').read_text())
    static.structural(m)
    operations = {x['rva']: x for x in m['operations']}
    direct = {x['rva'] for x in m['direct_optimizations']}
    cases = 0
    for base in [0, 1]:
        for profile in PROFILES:
            fixture = static.Fixture('win32k.sys', profile, base)
            for item in m['items']:
                for seed in range(4):
                    fixture.trial(item, operations.get(item['rva']), seed, item['rva'] in direct)
                    cases += 1
    cas.OUT = folder
    cm = json.loads((PAYLOAD/'cas.json').read_text())
    cpl3 = cas.user_tests(cm['user'], native_rva=0x5158)
    result = dict(passed=True, win32k_mp_cases=cases, kernel32_mp_cpl3=cpl3,
        kernel32_mp_sha256=hashlib.sha256(mp_kernel32).hexdigest(),
        win32k_mp_sha256=m['output_sha256'],
        kernel32_smash_locks_exact_up=True, native_mp_lock_prefixes_preserved=True,
        both_cpu_paths=True, profiles=len(PROFILES), two_load_bases=True,
        limits='CPL3 CAS tests mock the existing private service contract. Real 386 CAS service is in the UP kernel. MP >=486 follows the native CMPXCHG path; multiple 386 CPUs are unsupported.')
    (WORK/'variant-tests.json').write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result, indent=2), flush=True)


if __name__ == '__main__':
    main()
