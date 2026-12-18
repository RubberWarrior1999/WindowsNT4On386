"""Prepare one whole-DLL component candidate, without replacing the system GDI32."""
from v51_common import *
def main():
    row=read(OUT/'GDI-PolyTextOutW-function-contract.json');source=Path(row['source']);raw=bytearray(source.read_bytes());p=pe(bytes(raw))
    old=bytes.fromhex(row['old']);new=bytes.fromhex(row['new']);at=p.get_offset_from_rva(row['window'][0]);assert raw[at:at+len(old)]==old
    raw[at:at+len(old)]=new;checksum=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');struct.pack_into('<I',raw,checksum,0);struct.pack_into('<I',raw,checksum,pe(bytes(raw)).generate_checksum())
    candidate=OUT/'offline-candidates/G51NEW.DLL';put(candidate,bytes(raw))
    expected=read(PREV/'arithmetic-admission.json')['rows'][0]['hypothetical_patched_sha256'];assert sha(candidate)==expected
    files=[dict(guest='/WINNT/SYSTEM32/G51OLD.DLL',source=str(source),sha256=sha(source)),dict(guest='/WINNT/SYSTEM32/G51NEW.DLL',source=str(candidate),sha256=sha(candidate))]
    emit('GDI-alias-files.json',files)
    emit('GDI-alias-preparation.json',dict(source_sha256=sha(source),candidate_sha256=sha(candidate),
        changed_window=[row['window'][0],len(old)],changed_checksum_offset=checksum,
        full_file_length_unchanged=True,imports_exports_fixups_and_entry_unchanged=True,
        production_module_replaced=False,scope='Whole-DLL component test only, aliases in a disposable diagnostic process'))
    launcher=(ROOT/'run_guest_v51_r4.py').read_text()
    launcher=launcher.replace("parser.add_argument('--vm-from')","parser.add_argument('--vm-from')\n    parser.add_argument('--files')\n    parser.add_argument('--expected-initial')")
    needle="    config = configparser.ConfigParser()"
    replacement="""    if args.files:
        files=read(OUT/args.files)
        for item in files:
            payload=Path(item['source']);assert sha(payload)==item['sha256']
            assert item['guest'].startswith('/WINNT/SYSTEM32/')
            writer.put_guest(vm/'disk-cas-lab.img',item['guest'],payload.read_bytes())
    config = configparser.ConfigParser()"""
    assert needle in launcher;launcher=launcher.replace(needle,replacement)
    needle="    launch = setup(exe, folder, vm)"
    replacement="""    initial=[dict(name=p.name,sha256=sha(p),bytes=p.stat().st_size)for p in vm.glob('*.img')]
    if args.expected_initial:
        old={Path(r['path']).name:r['sha256']for r in read(OUT/args.expected_initial)['disk_hashes']}
        assert {r['name']:r['sha256']for r in initial}==old,'Initial disk contents differ between timing cohorts'
    emit(args.name+'-initial-media.json',dict(images=initial,configuration_sha256=sha(vm/'86box.cfg'),
         NVR=[dict(name=str(p.relative_to(vm)),sha256=sha(p))for p in(vm/'nvr').rglob('*')if p.is_file()],
         expected_media_comparison_passed=bool(args.expected_initial),system_optimization_integrated=False))
    launch = setup(exe, folder, vm)"""
    assert needle in launcher;launcher=launcher.replace(needle,replacement)
    put(ROOT/'run_guest_v51_r5.py',launcher.encode())
    emit('launcher-r5.json',dict(runner_sha256=sha(ROOT/'run_guest_v51_r5.py'),parent_sha256=sha(ROOT/'run_guest_v51_r4.py'),
         expected_media_identity_asserted_before_launch=True,extra_component_files_hash_checked=True))
if __name__=='__main__':main()
