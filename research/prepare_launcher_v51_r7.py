"""Avoid unused ROM scans and redundant whole-image reads for functional-only jobs."""
from v51_common import *
def main():
    source=(ROOT/'run_guest_v51_r6.py').read_text()
    old="source_files=[p for p in source.rglob('*')if p.is_file()]\n    estimate=sum(sparse_estimate(p)if p.suffix.lower()=='.img' else p.stat().st_size for p in source_files)+280_000_000"
    new="""source_files=[p for p in source.iterdir()if p.is_file()]+[p for p in(source/'nvr').rglob('*')if p.is_file()]
    # Virtual lengths are a conservative upper bound even if every disk hole
    # becomes allocated. ROMs are shared read-only, not copied or scanned.
    estimate=sum(p.stat().st_size for p in source_files)+280_000_000
    print('V51 conservative storage preflight',estimate,'bytes; ROM library reused read-only',flush=True)"""
    assert old in source;source=source.replace(old,new)
    old="initial=[dict(name=p.name,sha256=sha(p),bytes=p.stat().st_size)for p in vm.glob('*.img')]"
    new="""initial=[dict(name=p.name,sha256=sha(p),bytes=p.stat().st_size)for p in vm.glob('*.img')]if args.expected_initial else []
    print('V51 private sparse clone and verified diagnostic writes ready',args.name,flush=True)"""
    assert old in source;source=source.replace(old,new)
    source=source.replace("expected_media_comparison_passed=bool(args.expected_initial),system_optimization_integrated=False))",
        "expected_media_comparison_passed=bool(args.expected_initial),functional_runs_use_verified_clone_and_write_recipe=not bool(args.expected_initial),clone_plan_sha256=sha(folder/'storage-plan.json'),diagnostic_sha256=sha(lab/'U43LAB.EXE'),system_optimization_integrated=False))")
    put(ROOT/'run_guest_v51_r7.py',source.encode())
    emit('launcher-r7.json',dict(parent_sha256=sha(ROOT/'run_guest_v51_r6.py'),runner_sha256=sha(ROOT/'run_guest_v51_r7.py'),
        decision='Reduce host I/O before remaining functional tests; do not change the measured AddRef cohorts',
        unused_ROM_library_no_longer_enumerated_for_estimate=True,
        source_virtual_disk_lengths_used_as_conservative_growth_bound=True,
        sparse_clone_expanded_byte_identity_still_SHA256_verified=True,
        diagnostic_and_extra_files_still_hash_checked_and_read_back=True,
        full_initial_image_hash_comparison_preserved_when_expected_initial_supplied=True,
        functional_only_runs_use_bound_clone_and_write_recipe_instead_of_another_full_image_read=True,
        completed_timing_artifacts_not_rewritten=True))
    print('Functional launcher r7 ready; no guest logic or emulator changes',flush=True)
if __name__=='__main__':main()
