"""Retain the link-denied preparation and reuse its unstarted private disks."""
from v51_common import *
def main():
    folder=OUT/'AddRef-timing-periodic386-r1'
    assert not (folder/'reports').exists()
    source_vm=PREV/'directdraw-s3-386-r1/vm';images=[]
    for path in (folder/'vm').glob('*.img'):
        original=source_vm/path.name;assert sha(path)==sha(original)
        images.append(dict(path=str(path),sha256=sha(path),source=str(original),source_equal=True))
    assert len(images)>=2
    emit('AddRef-preparation-r1-negative.json',dict(stage='Before emulator launch',
        error='WinError 5 creating v51-only content hardlinks; no VM launched',
        parent_or_protected_files_modified=False,existing_private_images=images,
        resolution='Reuse verified unstarted private images; -R reads the protected ROM library, private NVR remains separate',
        source_runner_sha256=sha(ROOT/'run_guest_v51.py')))
    source=(ROOT/'run_guest_v51.py').read_text()
    source=source.replace("parser.add_argument('--trace',action='store_true')","parser.add_argument('--trace',action='store_true')\n    parser.add_argument('--reuse-prepared',action='store_true')\n    parser.add_argument('--lifecycle',action='store_true')")
    source=source.replace("assert not folder.exists(), 'A new cohort name is required'","assert not folder.exists() or (args.reuse_prepared and not(folder/'reports').exists()), 'Fresh cohort or verified unstarted preparation required'")
    source=source.replace('folder.mkdir(parents=True)','folder.mkdir(parents=True,exist_ok=args.reuse_prepared)')
    old='shutil.copytree(source,vm,copy_function=copy_file)'
    replacement="""if args.reuse_prepared:
        for path in source.glob('*.img'):
            assert sha(vm/path.name)==sha(path),'Reused image is not the preserved initial preparation'
            clone_records.append(dict(source=str(path),destination=str(vm/path.name),sha256=sha(path),reused_unstarted_private_image=True))
    else:
        shutil.copytree(source,vm,copy_function=copy_file,ignore=shutil.ignore_patterns('roms'))"""
    assert old in source;source=source.replace(old,replacement)
    source=source.replace("if args.trace:\n", "if args.lifecycle:\n        os.environ['NT4_V49_TRACE']=str(folder/'lifecycle-events.jsonl')\n        os.environ['NT4_V49_TARGETS']=str(ROOT/'performance-v49/consumer-targets.txt')\n    if args.trace:\n")
    source=source.replace("system_candidate_integrated=False))","system_candidate_integrated=False,lifecycle_trace_sha256=sha(folder/'lifecycle-events.jsonl')if args.lifecycle else None))")
    put(ROOT/'run_guest_v51_r2.py',source.encode())
    emit('launcher-r2.json',dict(source_sha256=sha(ROOT/'run_guest_v51.py'),
        generated_sha256=sha(ROOT/'run_guest_v51_r2.py'),
        ROM_library_read_path=str(PREV/'directdraw-s3-386-r1/vm/roms'),
        hardlinks_required=False,protected_parent_ROMS_not_copied_or_written=True,
        recovered_private_images=len(images)))
if __name__=='__main__':main()
