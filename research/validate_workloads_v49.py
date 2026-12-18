"""Validate retained v49 evidence without modifying guest disks or old reports."""
from v49_common import *
from collections import Counter, defaultdict
from inspect_installed_boot import FAT16


def main():
    contract = read(OUT/'observer-contract-r2.json')
    observer = OUT/'observer-r2'
    for name, key in [('86Box.exe', 'exe_sha256'), ('386.c', 'source_sha256'),
                      ('v49_observer.h', 'header_sha256')]:
        assert sha(observer/name) == contract[key], name
    specs = contract['targets']
    expected = ''.join(f"{s['pc']:x} {len(bytes.fromhex(s['bytes']))} {s['kind']} {s['reg']} {s['width']} {s['bytes']}\n" for s in specs)
    assert (OUT/'consumer-targets.txt').read_text() == expected
    for s in specs:
        path = REF/'consumer-images'/s['module']
        assert sha(path) == s['image_sha256']
        image = pe(path.read_bytes())
        assert image.OPTIONAL_HEADER.ImageBase+s['rva'] == s['pc']
        assert image.get_data(s['rva'], len(bytes.fromhex(s['bytes']))).hex() == s['bytes']

    unit_on = read(OUT/'observe-unit-on-result.json')
    unit_off = read(OUT/'observe-unit-off-result.json')
    assert unit_on['passed'] and unit_off['passed']
    assert unit_on['records'] == unit_off['records']
    unit_events = [json.loads(l) for l in Path(unit_on['trace']).read_text().splitlines()]
    assert sha(unit_on['trace']) == unit_on['trace_sha256']
    assert len(unit_events) == 1 and unit_events[0]['pc'] == 0x10000
    assert unit_events[0]['before'][2] == 0x308
    assert unit_events[0]['sequential'] == 1 and unit_events[0]['fault'] == 0

    meta = read(OUT/'representative-r4-result.json')
    folder = Path(meta['folder'])
    raw = (folder/'V49WORK.BIN').read_bytes()
    assert hashlib.sha256(raw).hexdigest() == meta['journal_sha256']
    words = struct.unpack('<4096I', raw)
    assert words[:4] == (0x4902da7a, 44, 0, 0x4902d00d)
    records = [list(words[32+n*5:37+n*5]) for n in range(words[1])]
    controls = [r for r in records if r[0] == 1]
    text = [r for r in records if r[0] == 2]
    dialogs = [r for r in records if r[0] == 3]
    directdraw = [r for r in records if r[0] == 4]
    assert len(controls) == 24 and all(r[3:] == [1, 1] for r in controls)
    assert [r[1] for r in text] == list(range(1, 17))
    assert all(r[2] == 1 and r[3] > 0 and r[4] > 0 for r in text)
    assert len(dialogs) == 3 and all(r[2:4] == [0, 0] and r[4] >= 1 for r in dialogs)
    assert len(directdraw) == 1 and directdraw[0][1] == 0
    assert directdraw[0][2] & 0x80000000  # A failure is NOT a blit validation.
    report = read(folder/'reports/run/result.json')
    assert all(int(v, 16) == 0 for v in report['bugcheck'])
    assert report['V43'][2] == 0x43b0d00d and report['V43'][11] == 0
    assert meta['CPU']['hz'] == 40000000 and meta['CPU']['family'] == 'am386dx'
    lab = OUT/'representative-lab-r4'
    build = read(OUT/'representative-contract-r4.json')
    assert sha(lab/'U43LAB.EXE') == build['exe_sha256'] == meta['source_exe_sha256']
    assert sha(ROOT/'representative_v49_r4.c') == build['source_sha256']
    imports = []
    for module in pe((lab/'U43LAB.EXE').read_bytes()).DIRECTORY_ENTRY_IMPORT:
        name = module.dll.decode().lower()
        path = REF/'sources'/name
        if not path.exists():
            path = REF/'consumer-images'/name
        exports = {e.name for e in pe(path.read_bytes()).DIRECTORY_ENTRY_EXPORT.symbols if e.name}
        for entry in module.imports:
            assert entry.name in exports, (name, entry.name)
            imports.append([name, entry.name.decode()])
    fs = FAT16(folder/'vm'/meta['disk'])
    disk_hashes = []
    try:
        assert fs.content('/V49WORK.BIN') == raw
    finally:
        fs.close()
    fs = FAT16(folder/'vm'/'disk-cas-lab.img')
    try:
        for name in ['KERNEL32.DLL', 'NTDLL.DLL', 'CSRSRV.DLL', 'USER32.DLL',
                     'GDI32.DLL', 'NTOSKRNL.EXE']:
            digest = hashlib.sha256(fs.content('/WINNT/SYSTEM32/'+name)).hexdigest()
            assert digest == sha(REF/'sources'/name.lower()), name
            disk_hashes.append(dict(module=name, sha256=digest))
    finally:
        fs.close()

    trace = Path(meta['trace'])
    assert sha(trace) == meta['trace_sha256']
    events = [json.loads(l) for l in trace.read_text().splitlines()]
    assert len(events) < 100000  # Observer cap not reached in this trace.
    counts = Counter()
    products = defaultdict(list)
    previous_tsc = -1
    for x in events:
        assert x['type'] == 'event' and x['tsc'] >= previous_tsc
        previous_tsc = x['tsc']
        s = specs[x['id']]
        assert x['pc'] == s['pc'] and x['identity'][-1] == 1 and x['cpl'] == 3
        assert not x['fault'] and x['delta'] >= x['body'] >= 0
        counts[s['module']+':'+s['label']] += 1
        if s['kind'] != 5:
            continue
        assert x['sequential'] == 1
        width, reg = s['width'], s['reg']
        mask = (1 << width)-1
        value = x['before'][reg] & mask
        instruction = bytes.fromhex(s['bytes'])
        immediate = int.from_bytes(instruction[-(4 if instruction[0] == 0x69 else 1):], 'little', signed=True)
        want = (value*immediate) & mask
        assert x['after_regs'][reg] == ((x['before'][reg] & ~mask) | want)
        assert all(a == b for i, (a, b) in enumerate(zip(x['before'], x['after_regs'])) if i != reg)
        products[s['module']].append(dict(input=value, process=x['identity'][2],
                                        body_cycles=x['body'], delta_cycles=x['delta']))
    multiplication = []
    for s in specs:
        if s['kind'] != 5:
            continue
        rows = products[s['module']]
        multiplication.append(dict(module=s['module'], rva=s['rva'], width=s['width'],
                                   events=len(rows), input_histogram=dict(sorted(Counter(r['input'] for r in rows).items())),
                                   process_ids=sorted({r['process'] for r in rows}),
                                   normal_register_results_verified=len(rows), flags_captured=False))
    emit('workload-validation.json', dict(passed=True, scope='retained r4 functional evidence',
         records=records, control_smoke_cases=len(controls), PolyTextOutW_cases=len(text),
         dialogs_cancelled_without_error=len(dialogs),
         DirectDraw=dict(status='NOT_SUPPORTED_IN_COHORT', HRESULT=f'0x{directdraw[0][2]:08x}', blits_verified=0),
         workload_label_correction='r4 uses PolyTextOutW; historical contract text says PolyTextOutA',
         imports_verified=imports, system_disk_hashes=disk_hashes, journal_sha256=meta['journal_sha256'],
         trace_sha256=meta['trace_sha256'], source_exe_sha256=meta['source_exe_sha256'],
         observer_unit_records_equal=True, observer_qualification_scope='one synthetic MOV; source/targets and retained events checked',
         event_count=len(events), event_counts=dict(counts), multiplication=multiplication,
         COMCTL32_and_DDRAW_target_windows_exercised=False,
         negative_and_large_IMUL_inputs_observed=False, full_application_certification=False,
         new_system_candidate_installed=False, cold_boot_install_or_durability_certified=False))
    print('Workload PASS:', len(controls), 'control smoke cases,', len(text), 'PolyTextOutW,', len(dialogs), 'dialogs;', len(events), 'events')
    print('DirectDraw unavailable:', hex(directdraw[0][2]), '; COMCTL/DDRAW target coverage remains zero')
    print('IMUL normal-register results verified:', sum(r['events'] for r in multiplication))


if __name__ == '__main__':
    main()
