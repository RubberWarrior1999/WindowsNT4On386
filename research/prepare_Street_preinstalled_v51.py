"""Prepare a launch-only 386 test, gated on a verified closed 486 installation."""
from v51_common import *
source=ROOT/'StreetChaves_test_v51_r2.c';text=source.read_text()
start=text.index('HMODULE setup=LoadLibraryA("SETUPAPI.DLL")')
end=text.index('lstrcpyA(exe,root51);',start)
digest=sha(OUT/'StreetChaves-payload.json')
gate='char ready51[MAX_PATH],stamp51[65];GetSystemDirectoryA(ready51,MAX_PATH);lstrcatA(ready51,"\\\\V51READY.TXT");DWORD received51=0;HANDLE readyfile51=CreateFileA(ready51,GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);BOOL readyok51=readyfile51!=INVALID_HANDLE_VALUE&&ReadFile(readyfile51,stamp51,sizeof(stamp51),&received51,0)&&received51==64;if(readyfile51!=INVALID_HANDLE_VALUE)CloseHandle(readyfile51);const char expected51[]="'+digest+'";for(DWORD i51=0;i51<64&&readyok51;i51++)if(stamp51[i51]!=expected51[i51])readyok51=FALSE;note51(8,readyok51,received51,355,50116403,0,0,0);J[9]=readyok51;if(!readyok51){errors++;goto done;} '
text=text[:start]+gate+text[end:]
target=ROOT/'StreetChaves_preinstalled_v51.c';put(target,text.encode())
marker=OUT/'Street-preinstalled-r1/V51READY.TXT';put(marker,digest.encode())
emit('Street-preinstalled-files.json',[dict(source=str(marker),sha256=sha(marker),guest='/WINNT/SYSTEM32/V51READY.TXT')])
runner=(ROOT/'run_guest_v51_r9.py').read_text()
old="parser.add_argument('--vm-from')";assert runner.count(old)==1
runner=runner.replace(old,old+"\n    parser.add_argument('--seed-from')")
old="source = PREV/'directdraw-s3-386-r1/vm'";assert runner.count(old)==1
new="""source = (OUT/args.seed_from).resolve() if args.seed_from else PREV/'directdraw-s3-386-r1/vm'
    if args.seed_from:
        assert not args.vm_from and not args.reuse_prepared
        assert source.is_relative_to(OUT.resolve())
        assert args.seed_from=='StreetChaves486-r1/vm'
        assert (OUT/'StreetChaves486-r1-queue-status.json').exists()
        installation=read(OUT/'StreetChaves486-r1-installed-payload-audit.json')
        assert installation['all_original_members_byte_identical']
        assert installation['disk_image_sha256']==sha(source/'disk-cas-lab.img')
        assert not(OUT/'active-vm.lock').exists()
"""
runner=runner.replace(old,new)
old="if args.display == 's3':";assert runner.count(old)==1
runner=runner.replace(old,"if args.display == 's3' and not args.seed_from:")
runner=runner.replace('old=4,new=1','old=value[\'value\'],new=1')
runner=runner.replace("method='NTFS sparse RAW files, byte-identity checked; v50-only content-addressed ROM hardlinks'","method='NTFS sparse RAW files, source/destination full hashes verified; shared read-only ROM library'")
put(ROOT/'run_guest_v51_r10.py',runner.encode())
audit=(ROOT/'audit_Street_install_v51.py').read_text()
old="result=dict(payload_manifest_sha256=sha(OUT/'StreetChaves-payload.json'),";assert audit.count(old)==1
audit=audit.replace(old,"result=dict(disk_image_sha256=sha(folder/'vm/disk-cas-lab.img'),payload_manifest_sha256=sha(OUT/'StreetChaves-payload.json'),")
put(OUT/'methods/audit_Street_install_v51_r2.py',audit.encode())
put(ROOT/'audit_Street_install_v51_r2.py',audit.encode())
emit('Street-preinstalled-r1-protocol.json',dict(source_sha256=sha(target),runner_sha256=sha(ROOT/'run_guest_v51_r10.py'),
    host_ready_marker_binds_payload_manifest=digest,requires_all_355_original_file_hashes=True,
    requires_closed_486_seed_full_disk_hash=True,source_seed_not_modified=True,
    new_386_clone_sparse_and_full_hash_verified=True,
    existing_seed_registry_hives_preserved_without_offline_edit=True,
    no_new_media_or_executable_modifications=True,preparation_only_not_a_run=True,
    original_game_assets_retained=True,CPU_386_game_result_must_be_observed_separately=True,
    launch_only_guest_does_not_claim_to_have_extracted_files=True))
print('Launch-only Street 386 recipe prepared; blocked until closed native installation hashes all match',flush=True)
