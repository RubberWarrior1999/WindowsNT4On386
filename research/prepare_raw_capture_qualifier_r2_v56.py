from v56_common import *
p=ROOT/'qualify_raw_capture_v56.py';s=p.read_text()
setup="""    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,p.get_memory_mapped_image())
    stack=0x70000000;leaf=0x62000000;stop=0x63000000
    for at,n in[(stack,0x10000),(leaf,0x1000),(stop,0x1000)]:u.mem_map(at,n)
"""
assert setup in s;s=s.replace(setup,'    stack=0x70000000;leaf=0x62000000;stop=0x63000000\n')
needle='    for kind in range(5):\n'
replacement=needle+'''        u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,p.get_memory_mapped_image())
        for at,length in[(stack,0x10000),(leaf,0x1000),(stop,0x1000)]:u.mem_map(at,length)
'''
s=s.replace(needle,replacement).replace('raw-capture-byte-qualification.json','raw-capture-byte-qualification-r2.json')
put(ROOT/'qualify_raw_capture_r2_v56.py',s.encode())
emit('sync-profile/raw-capture-qualifier-revision.json',dict(first_driver_sha256=sha(p),r2_driver_sha256=sha(ROOT/'qualify_raw_capture_r2_v56.py'),
    original_failure='Invalid memory fetch; exact failing iteration not persisted',
    traced_diagnostic_passed_all_five_cases=True,
    change='Fresh Unicorn instance for each argument-count case; remove cross-case rewritten-leaf translation/state ambiguity',
    no_claim_that_a_specific_Unicorn_bug_is_proved=True,compiled_guest_harness_unchanged=True,
    first_failed_driver_and_traced_diagnostic_retained=True))
