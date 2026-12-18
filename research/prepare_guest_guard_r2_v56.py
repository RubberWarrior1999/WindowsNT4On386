from v56_common import *
s=(ROOT/'run_guest_v56.py').read_text()
needle='    try:main()\n    finally:LOCK.unlink()'
replacement='''    try:
        choices=[ROOT/'performance-v55/selected-route-steady386-r2-compact-checkpoint.json']+list(OUT.glob('*compact-checkpoint.json'))
        latest=max(choices,key=lambda p:p.stat().st_mtime_ns);sealed=read(latest)
        assert sealed['passed']and sealed['full_stream_reconstruction_SHA256_verified']
        for row in sealed['manifest']['disks']:assert sha(WORK/row['name'])==row['sha256'],'WORK diverged; preserve it rather than overwrite'
        main()
    finally:LOCK.unlink()'''
assert needle in s;s=s.replace(needle,replacement);put(ROOT/'run_guest_r2_v56.py',s.encode())
emit('sync-profile-binding.json',dict(protocol_sha256=sha(OUT/'sync-profile-predeclared.json'),targets_sha256=sha(OUT/'sync-profile-targets.json'),
    target_text_sha256=sha(OUT/'sync-profile-targets.txt'),runner_sha256=sha(ROOT/'run_guest_r2_v56.py'),
    original_runner_retained=True,WORK_disks_checked_again_before_mutation=True,
    observer_sha256=sha(ROOT/'performance-v55/aggregate-observer-r2/86Box.exe'),
    parent_qualifier_sha256=sha(ROOT/'performance-v55/aggregate-ROM-r2-qualification.json')))
print('WORK guard added in new r2 runner; parent and earlier runners unchanged')
