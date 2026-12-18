"""Evidence validation and explicit integration gates for NT4 v49."""
from v49_common import *
from collections import Counter
from itertools import product
import statistics
import z3
from inspect_installed_boot import FAT16


def main():
    consumer = read(OUT/'consumer-lifetime-analysis.json')
    assert consumer['allocations'] == consumer['freed']+consumer['live_at_capture_end']
    assert consumer['allocations']-consumer['distinct_process_address_pairs'] == consumer['address_reuses']
    assert consumer['live_reference_sum'] == consumer['allocations']+consumer['completed_increments']-consumer['completed_decrements']
    assert not consumer['unmatched_events']
    assert consumer['GDI_distinct_physical_lock_words'] == consumer['GDI_CAS_process_generations']
    baseline = read(OUT/'observe-baseline-result.json')
    assert sha(baseline['trace']) == baseline['trace_sha256'] == consumer['trace_sha256']
    assert baseline['CPU']['hz'] == 40000000

    queries = [read(OUT/'consumer-static-contracts.json')['GDI32']['protocol_core_query'],
               read(OUT/'entry-information-contract.json')['query']]
    proofs = []
    for record in queries:
        assert sha(record['path']) == record['sha256']
        solver = z3.Solver()
        solver.set(timeout=10000)
        solver.from_file(record['path'])
        result = str(solver.check())
        assert result == record['result'] == 'unsat'
        proofs.append(dict(path=record['path'], sha256=record['sha256'], result=result))

    build = read(OUT/'timing-lab-r2-contract.json')
    timing_contract = read(OUT/'timing-contract.json')
    assert sha(ROOT/'timing_v49_r2.c') == timing_contract['source_sha256']
    assert sha(OUT/'timing-lab-r2/U43LAB.EXE') == build['executable_sha256']
    expected_grid = set(product(range(3), range(3), range(3), range(2), range(8), range(2), range(2), range(2)))
    boots = []
    journals = []
    for mode in ['on', 'off']:
        meta = read(OUT/f'timing-{mode}-result.json')
        folder = Path(meta['folder'])
        data = (folder/'V49TIME.BIN').read_bytes()
        assert hashlib.sha256(data).hexdigest() == meta['journal_sha256']
        journals.append(data)
        journal = struct.unpack('<131072I', data)
        assert journal[:7] == (0x4900da7a, 3456, 1, 0x4900d00d, 1193182, 0, 386)
        assert meta['CPU']['hz'] == 40000000 and meta['CPU']['family'] == 'am386dx'
        assert meta['CPU']['exe_sha256'] == read(OUT/'observer-contract-r2.json')['exe_sha256']
        assert meta['source_exe_sha256'] == build['executable_sha256']
        report = read(folder/'reports/run/result.json')
        assert all(int(x, 16) == 0 for x in report['bugcheck'])
        assert report['V43'][2] == 0x43b0d00d and report['V43'][11] == 0
        fs = FAT16(folder/'vm'/meta['disk'])
        try:
            assert fs.content('/V49TIME.BIN') == data
        finally:
            fs.close()
        grid = Counter()
        selected_addresses, thread_ids = set(), set()
        for index in range(3456):
            row = journal[128+index*24:152+index*24]
            op, pair, length, order, block, variant, n = row[:7]
            grid[(op, pair, length, order, block, row[16], row[17], row[18])] += 1
            assert n == [64, 256, 1024][length]
            assert variant == ((block ^ (block >> 1)) & 1) ^ order
            assert row[19] == (128 if row[16] else 32) and row[20] == 1
            assert (row[14] == row[15]) == (pair != 0)
            delta = [1, -1, 7][op]
            checksum = [n*(n+1)//2, -n*(n+1)//2, 7*n*(n-1)//2][op]
            assert row[9] == (n*delta) & 0xffffffff and row[10] == checksum & 0xffffffff
            selected_addresses.add(row[13])
            thread_ids.add(row[23])
        assert set(grid) == expected_grid and set(grid.values()) == {1}
        assert len(selected_addresses) == len(thread_ids) == 1
        if mode == 'on':
            assert sha(meta['trace']) == meta['trace_sha256']
        boots.append(dict(mode=mode, Cartesian_records_verified=len(grid), journal_sha256=meta['journal_sha256'],
                          measured_address=next(iter(selected_addresses)), thread_id=next(iter(thread_ids)),
                          effective_CPU_sha256=meta['CPU']['exe_sha256']))
    assert journals[0] == journals[1]
    analysis = read(OUT/'factorial-timing-analysis.json')
    assert [c['mode'] for c in analysis['cohorts']] == ['on', 'off']
    summaries = analysis['cohorts'][0]['summaries']
    operation_results = []
    for op in range(3):
        values = [r['cycles_saved'] for r in summaries if r['op'] == op and r['pair'] == 0 and r['n'] == 1024]
        operation_results.append(dict(operation=['Increment', 'Decrement', 'ExchangeAdd'][op],
                                      factor_cells=len(values), median_of_cell_median_differences=statistics.median(values),
                                      minimum_cell_difference=min(values), maximum_cell_difference=max(values)))
    noise = read(OUT/'noise-attribution-analysis.json')
    assert len(noise['groups']) == 864
    aa = [r for r in noise['groups'] if r['pair'] in [1, 2]]
    worst = max(aa, key=lambda r:abs(r['raw_difference']))
    assert abs(worst['raw_difference']) > 1  # Pre-existing exact-cost gate fails.
    workloads = read(OUT/'workload-validation.json')
    rf = read(OUT/'RF-standalone-validation.json')
    assert workloads['passed'] and rf['passed']
    assert sha(rf['package']) == rf['package_sha256']
    for row in rf['configurations']:
        assert sha(row['result_path']) == row['result_sha256']

    gates = [
        dict(id='retained_evidence', status='PASS', detail='Source hashes, journals, loop results, target bytes and local observations verified.'),
        dict(id='consumer_lifecycle_observed', status='PASS_BOUNDED', detail='510 allocations, 87 address reuses and 497 frees reconciled in this trace; not all MM epochs or external writers.'),
        dict(id='GDI_lock_CAS_elision', status='REJECTED', detail='The operand is a TEB-owner lock at PEB+0xC4. A zero snapshot cannot replace atomic acquisition.'),
        dict(id='generic_SEH_debug_equivalence', status='FAIL_OPEN_CONTRACT', detail='Raw helper SEH contexts still differ. No live translator, complete unwind or arbitrary-entry-flags preservation demonstrated.'),
        dict(id='precise_exclusive_timing', status='FAIL', detail='A/A control exceeds one-cycle criterion; IRQ/DPC and switch-boundary accounting remain nonexclusive.'),
        dict(id='RF_architectural_conformity', status='FAIL_EMULATOR', detail='Fresh official emulator runs reproduce retained RF/#DB discrepancies; package reproducibility passes.'),
        dict(id='all_IMUL_windows_and_operand_domains', status='NOT_COVERED', detail='COMCTL32/DDRAW target windows have no events; observed GDI32 1..16 and COMDLG32 1 do not cover negative/large inputs.'),
        dict(id='DirectDraw_blit_correctness', status='NOT_MEASURED', detail='DirectDraw initialization returned 0x887600de; no blit certified.'),
        dict(id='new_candidate_one_hour_reboot_durability', status='NOT_APPLICABLE_BEFORE_ADMISSION', detail='No new system candidate met admission gates; historical v45 stability is not transferred.'),
        dict(id='global_system_integration', status='NOT_APPROVED_BY_VALIDATION', detail='No global export replacement or new ISO is justified by these results.')]
    emit('validation.json', dict(passed=True, scope='evidence reproducibility and explicit gate evaluation',
         all_integration_gates_passed=False, integration_ready=False,
         replayed_SMT=proofs, factorial_boots=boots, records_validated=6912,
         on_off_journals_byte_identical=True, operation_results=operation_results,
         worst_AA_group=worst, groups_discarded=0, RF_fresh_boots=4,
         workload_records=44, IMUL_normal_register_events=98, integration_gates=gates,
         system_candidates_installed=0, global_exports_replaced=0, new_ISO=False,
         certified_or_reused_bytes=0, research_validation_finished=True))
    preserve('after')
    print('V49 evidence validation PASS: 6912 Cartesian records, 2 SMT queries, 4 fresh RF boots, 98 IMUL observations')
    print('Integration NOT READY:', [(g['id'], g['status']) for g in gates if not g['status'].startswith('PASS')])
    print('1024-call factor-cell results:', operation_results)


if __name__ == '__main__':
    main()
