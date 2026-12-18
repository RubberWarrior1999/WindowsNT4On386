"""Append the verified v20 payloads and fast-CAS kernel to the retained v12 CD.

Never overwrite a source ISO. Preserve El Torito and every unrelated file.
Keep NT4's distinct UP/MP KERNEL32 variants and their original LOCK prefixes.
"""
from pathlib import Path
import argparse, ctypes, hashlib, io, json, re, shutil, struct, subprocess, sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / 'xp486-cpuid/tools/python'))
import pycdlib
import pefile
import promote_vm_v19 as release

SOURCE_SHA = '3cf48d8c30f11c9c5d319a68c83e36dd8b0ace20439df6ef4a7160183d38529d'
FAST_SHA = 'cb0b000b68b8b4fa630cf7255f9f0fb9788b33d0871b7c1f432f4aafa7b384ce'
WORK = ROOT / 'reports/iso-v21'
PAYLOAD = ROOT / 'kernel-386-v20'
FAST = ROOT / 'cas-fast-v20'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def extract(cd, path, view='iso_path'):
    stream = io.BytesIO()
    cd.get_file_from_iso_fp(stream, **{view: path})
    return stream.getvalue()


def inventory(cd, view):
    return [d.rstrip('/') + '/' + f
            for d, _, files in cd.walk(**{view: '/'}) for f in files]


def record_offset(source, rec):
    parent = rec.parent
    with source.open('rb') as stream:
        stream.seek(parent.extent_location() * 2048)
        data = stream.read(parent.data_length)
    offsets = []
    offset = 0
    while offset < len(data):
        size = data[offset]
        if not size:
            offset = (offset // 2048 + 1) * 2048
            continue
        if data[offset+33:offset+33+data[offset+32]] == rec.file_identifier():
            offsets.append(parent.extent_location() * 2048 + offset)
        offset += size
    assert len(offsets) == 1, offsets
    return offsets[0]


def unpack(data, path):
    if data[:2] == b'MZ':
        return data
    assert data[:4] in [b'MSCF', b'SZDD'], (path, data[:8])
    folder = WORK / 'originals' / path.strip('/').replace('/', '__')
    folder.mkdir(parents=True, exist_ok=True)
    compressed = folder / 'source.cab'
    compressed.write_bytes(data)
    expanded = folder / 'expanded.bin'
    decompress = ctypes.WinDLL('setupapi').SetupDecompressOrCopyFileW
    decompress.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_void_p]
    decompress.restype = ctypes.c_uint
    result = decompress(str(compressed), str(expanded), None)
    assert result == 0, (path, result)
    payload = expanded.read_bytes()
    assert payload[:2] == b'MZ', path
    return payload


def known_hashes(name):
    hashes = set()
    for directory in ROOT.glob('kernel-386-v*'):
        for folder in [directory, directory/'user', directory/'user-source', directory/'source']:
            binary = folder / name
            if binary.exists():
                hashes.add(digest(binary))
            for mpath in folder.glob(name + '.*.json'):
                m = json.loads(mpath.read_text())
                hashes.update(v for k, v in m.items()
                              if isinstance(v, str) and 'sha256' in k and len(v) == 64)
    return hashes


def unlocked(data):
    """Reproduce NT4's documented FileFlags=1 ('smash locks') UP conversion."""
    p = pefile.PE(data=data)
    result = bytearray(data)
    config = getattr(p, 'DIRECTORY_ENTRY_LOAD_CONFIG', None)
    table = getattr(config.struct, 'LockPrefixTable', 0) if config else 0
    assert table
    for index in range(10000):
        value = int.from_bytes(p.get_data(table-p.OPTIONAL_HEADER.ImageBase+4*index, 4), 'little')
        if not value:
            break
        offset = p.get_offset_from_rva(value-p.OPTIONAL_HEADER.ImageBase)
        assert result[offset] in [0xf0, 0x90]
        result[offset] = 0x90
    else:
        raise AssertionError('Unterminated LOCK table')
    q = pefile.PE(data=bytes(result))
    struct.pack_into('<I', result, q.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'), q.generate_checksum())
    return bytes(result)


def kernel32_mp(original, up_original, patched):
    """Restore only five original MP LOCK bytes; prove smash-locks gives exact UP."""
    p = pefile.PE(data=original)
    checksum = p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
    differences = [i for i, (a, b) in enumerate(zip(original, up_original))
                   if a != b and not checksum <= i < checksum+4]
    assert len(original) == len(up_original) and len(differences) == 5
    output = bytearray(patched)
    mapping = json.loads((PAYLOAD/'user/kernel32.dll.atomic.json').read_text())['lock_prefix_table']
    assert {row['original_rva'] for row in mapping} == {p.get_rva_from_offset(at) for at in differences}
    final_pe = pefile.PE(data=patched)
    for row in mapping:
        at = final_pe.get_offset_from_rva(row['new_rva'])
        assert output[at] == 0x90
        output[at] = 0xf0
    q = pefile.PE(data=bytes(output))
    struct.pack_into('<I', output, checksum, q.generate_checksum())
    output = bytes(output)
    assert unlocked(original) == up_original
    assert unlocked(output) == patched
    folder = WORK/'variants'
    folder.mkdir(exist_ok=True)
    path = folder/'kernel32-mp.dll'
    path.write_bytes(output)
    return path, differences


def win32k_mp(original):
    """Rebuild MP detours from LOCK-prefixed instructions, without prefixing E9."""
    from static_386_plan import inspect
    import kernel_386_v14 as core
    assert sha(original) == '50b8d7bc2977acde6e5bcde8f02fabd42097c9f7f3903e00a78ab23ffa8574f0'
    folder = WORK/'mp-modules'
    (folder/'source').mkdir(parents=True, exist_ok=True)
    (folder/'source/win32k.sys').write_bytes(original)
    plan, _ = inspect(original)
    assert len(plan['items']) == 15 and not plan['failed'] and not plan['rejected']
    plan.update(name='win32k.sys', guest_path='/WINNT/SYSTEM32/WIN32K.SYS')
    previous = core.OUT
    try:
        core.OUT = folder
        metadata = core.build(plan, False)
    finally:
        core.OUT = previous
    # VGA's existing bridge addresses remain valid for both WIN32K variants.
    up = json.loads((PAYLOAD/'win32k.sys.static.json').read_text())
    assert metadata['helpers'] == up['helpers']
    result = (folder/'win32k.sys').read_bytes()
    p = pefile.PE(data=result)
    for row in metadata['lock_prefix_table']:
        assert p.get_data(row['new_rva'], 1) == b'\xf0'
        assert any(row['new_rva'] == op['native_rva'] for op in metadata['operations'])
    return folder/'win32k.sys', metadata


def gather(source):
    assert digest(source) == SOURCE_SHA, 'Not the verified retained NT4 v12 ISO'
    assert digest(FAST/'ntoskrnl.exe') == FAST_SHA
    assert json.loads((FAST/'safety.json').read_text())['passed']
    assert json.loads((FAST/'unit-tests.json').read_text())['passed']
    release.OUT = PAYLOAD
    rows = release.payloads()
    binaries = {}
    for guest, (binary, metadata) in sorted(rows.items()):
        assert digest(binary) == metadata['output_sha256'], binary
        binaries[binary.name.upper()] = binary
    binaries['NTOSKRNL.EXE'] = FAST/'ntoskrnl.exe'
    binaries['NTKRNLMP.EXE'] = PAYLOAD/'ntkrnlmp.exe'
    cd = pycdlib.PyCdlib()
    cd.open(str(source))
    paths = inventory(cd, 'iso_path')
    joliet = {p.upper(): p for p in inventory(cd, 'joliet_path')}
    patches, variants = [], []
    mp_graphics = None
    for name, binary in sorted(binaries.items()):
        allowed = known_hashes(name.lower())
        expected = binary.read_bytes()
        pe = pefile.PE(data=expected)
        assert pe.OPTIONAL_HEADER.CheckSum == pe.generate_checksum(), name
        candidates = [p for p in paths if p.startswith('/I386/') and
                      p.rsplit('/', 1)[-1].split(';')[0] in [name, name[:-1]+'_']]
        assert candidates, name
        patched = 0
        for path in candidates:
            original = extract(cd, path)
            expanded = unpack(original, path)
            oldsha = sha(expanded)
            selected_binary = binary
            selected_payload = expected
            if name == 'KERNEL32.DLL' and path == '/I386/KERNEL32.DL_':
                assert oldsha == '32c7c5e21d615fd749e936a83c31f7424c4ce8dd3191428d09cd51f9cfefbe47'
                up_original = unpack(extract(cd, '/I386/UNIPROC/KERNEL32.DL_'), '/I386/UNIPROC/KERNEL32.DL_')
                selected_binary, lock_offsets = kernel32_mp(expanded, up_original, expected)
                selected_payload = selected_binary.read_bytes()
                variants.append(dict(path=path, expanded_sha256=sha(selected_payload), lock_offsets=lock_offsets,
                    smash_locks_yields_exact_patched_up=True))
            elif name == 'WIN32K.SYS' and path == '/I386/WIN32K.SY_':
                if mp_graphics is None:
                    mp_graphics = win32k_mp(expanded)
                selected_binary, metadata = mp_graphics
                selected_payload = selected_binary.read_bytes()
                variants.append(dict(path=path, expanded_sha256=sha(selected_payload),
                    native_mp_lock_prefixes_preserved=True, lock_prefix_table=metadata['lock_prefix_table'],
                    unchanged_vga_helper_binding=True))
            elif oldsha not in allowed:
                converted = unlocked(expanded)
                assert sha(converted) in allowed, (path, 'Unexpected source build', oldsha)
                variants.append(dict(path=path, original_mp_sha256=oldsha,
                    known_installed_up_sha256=sha(converted), conversion='NT4 FileFlags=1 smash locks',
                    scope='Validated one-CPU UP payload; multiprocessor installations are outside this release.'))
            aliases = []
            for view, alias in [('iso_path', path), ('joliet_path', joliet[path.upper()])]:
                rec = cd.get_record(**{view: alias})
                assert extract(cd, alias, view) == original, (view, alias)
                aliases.append(dict(view=view, path=alias,
                    offset=record_offset(source, rec), old_extent=rec.extent_location(), old_length=rec.data_length))
            patches.append(dict(path=path, name=name, binary=str(selected_binary), original_sha256=sha(original),
                original_expanded_sha256=oldsha, expanded_sha256=sha(selected_payload),
                expanded_size=len(selected_payload), compressed=original[:2] != b'MZ', aliases=aliases))
            patched += 1
        assert patched, name
    layout_path = '/I386/LAYOUT.INF'
    layout = extract(cd, layout_path)
    sizes = {}
    for row in patches:
        sizes[row['name'].lower()] = max(sizes.get(row['name'].lower(), 0), row['expanded_size'])
    section = ''
    updated, layout_rows = [], []
    for line in layout.decode('latin1').splitlines(keepends=True):
        header = re.match(r'\s*\[([^]]+)\]', line)
        if header:
            section = header[1].lower()
        match = re.match(r'^(\s*([^=\s]+)\s*=\s*[^,]*,[^,]*,)(\d+)(.*)$', line.rstrip('\r\n'))
        if section == 'sourcedisksfiles' and match and match[2].lower() in sizes:
            size = sizes[match[2].lower()]
            ending = line[len(line.rstrip('\r\n')):]
            layout_rows.append(dict(name=match[2], old_size=int(match[3]), new_size=size))
            line = match[1] + str(size) + match[4] + ending
        updated.append(line)
    assert layout_rows
    layout_output = ''.join(updated).encode('latin1')
    layout_file = WORK/'LAYOUT.INF'
    layout_file.write_bytes(layout_output)
    aliases = []
    for view, alias in [('iso_path', layout_path), ('joliet_path', joliet[layout_path])]:
        rec = cd.get_record(**{view:alias})
        assert extract(cd, alias, view) == layout
        aliases.append(dict(view=view, path=alias, offset=record_offset(source, rec),
                            old_extent=rec.extent_location(), old_length=rec.data_length))
    patches.append(dict(path=layout_path, name='LAYOUT.INF', binary=str(layout_file),
        original_sha256=sha(layout), original_expanded_sha256=sha(layout), expanded_sha256=sha(layout_output),
        expanded_size=len(layout_output), compressed=False, aliases=aliases, kind='text'))
    boot = cd.eltorito_boot_catalog.initial_entry
    boot_fields = {key: getattr(boot, key) for key in ['boot_indicator', 'boot_media_type', 'load_segment',
                  'system_type', 'sector_count', 'load_rba']}
    loader = extract(cd, '/I386/SETUPLDR.BIN')
    assert loader == (ROOT/'installer-386/setupldr.bin').read_bytes()
    logon = unpack(extract(cd, '/I386/WINLOGON.EX_'), '/I386/WINLOGON.EX_')
    assert sha(logon) == 'e959e38eb3e359b9ae6991873a056053728390ba4f8d1ab4214bd2c4dd2761a7'
    cd.close()
    result = dict(source=str(source), source_sha256=SOURCE_SHA, version='v21-fast-CAS-experimental',
        guest_payload_paths=len(rows), unique_release_binaries=len(binaries),
        patches=patches, variants=variants, layout_size_updates=layout_rows, boot=boot_fields,
        installer_386_gate_preserved=True, production_winlogon_unmodified=True)
    WORK.mkdir(exist_ok=True)
    (WORK/'plan.json').write_text(json.dumps(result, indent=2)+'\n')
    return result


def pack(row):
    payload = Path(row['binary']).read_bytes()
    assert sha(payload) == row['expanded_sha256']
    if not row['compressed']:
        return payload
    folder = WORK/'packed'/row['name']
    folder.mkdir(parents=True, exist_ok=True)
    source = folder/row['name'].lower()
    source.write_bytes(payload)
    target = folder/(row['name'][:-1]+'_')
    result = subprocess.run(['makecab.exe', '/D', 'CompressionType=MSZIP', str(source), str(target)], capture_output=True)
    assert result.returncode == 0 and target.exists(), (row['path'], result.stdout, result.stderr)
    packed = target.read_bytes()
    assert packed[:4] == b'MSCF'
    # Verify the emitted archive independently before changing ISO records.
    assert unpack(packed, '/packed/'+row['name']) == payload
    return packed


def build(source, destination):
    assert not destination.exists(), 'Refusing to overwrite an ISO'
    assert destination.resolve().is_relative_to(ROOT.parent.resolve())
    plan = gather(source)
    packed = [(row, pack(row)) for row in plan['patches']]
    shutil.copyfile(source, destination)
    with destination.open('r+b') as stream:
        for row, payload in packed:
            stream.seek(0, 2)
            assert stream.tell() % 2048 == 0
            extent = stream.tell()//2048
            stream.write(payload)
            stream.write(bytes(-len(payload) % 2048))
            for alias in row['aliases']:
                for at, old, new in [(alias['offset']+2, alias['old_extent'], extent),
                                      (alias['offset']+10, alias['old_length'], len(payload))]:
                    stream.seek(at)
                    assert stream.read(8) == struct.pack('<I', old)+struct.pack('>I', old)
                    stream.seek(at)
                    stream.write(struct.pack('<I', new)+struct.pack('>I', new))
            row.update(new_extent=extent, stored_size=len(payload), stored_sha256=sha(payload))
        stream.seek(0, 2)
        volume = stream.tell()//2048
        descriptor_offsets = []
        for sector in range(16, 40):
            stream.seek(sector*2048)
            descriptor = stream.read(2048)
            assert descriptor[1:6] == b'CD001'
            if descriptor[0] == 255:
                break
            if descriptor[0] in [1, 2]:
                at = sector*2048+80
                descriptor_offsets.append(at)
                stream.seek(at)
                stream.write(struct.pack('<I', volume)+struct.pack('>I', volume))
        else:
            raise AssertionError('No volume descriptor terminator')
    plan.update(output=str(destination), output_sha256=digest(destination),
                output_size=destination.stat().st_size, descriptor_offsets=descriptor_offsets)
    verify(source, destination, plan)
    (WORK/'build.json').write_text(json.dumps(plan, indent=2)+'\n')
    return plan


def verify(source, destination, plan):
    old, cd = pycdlib.PyCdlib(), pycdlib.PyCdlib()
    old.open(str(source)); cd.open(str(destination))
    expected = {row['path']: row for row in plan['patches']}
    count = 0
    for view in ['iso_path', 'joliet_path']:
        before, after = inventory(old, view), inventory(cd, view)
        assert before == after, 'Directory structure changed'
        for path in before:
            key = path.upper()
            if key in expected:
                row = expected[key]
                payload = extract(cd, path, view)
                assert sha(payload) == row['stored_sha256'], (view, path)
                expanded = payload if row.get('kind') == 'text' else unpack(payload, '/verify/'+view+path)
                assert sha(expanded) == row['expanded_sha256'], path
            else:
                assert extract(cd, path, view) == extract(old, path, view), (view, path)
                count += 1
    boot = cd.eltorito_boot_catalog.initial_entry
    assert all(getattr(boot, k) == v for k, v in plan['boot'].items())
    with source.open('rb') as a, destination.open('rb') as b:
        a.seek(boot.load_rba*2048); b.seek(boot.load_rba*2048)
        assert a.read(boot.sector_count*512) == b.read(boot.sector_count*512)
    old.close(); cd.close()
    assert digest(source) == SOURCE_SHA
    plan.update(iso_and_joliet_all_payloads_verified=True, unchanged_file_aliases_verified=count,
                boot_image_unchanged=True, source_unchanged=True, native_486_preserved=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=ROOT.parent/'Windows NT 4.0 - 386 kernel v12 experimental.iso')
    parser.add_argument('--output', type=Path, default=ROOT.parent/'Windows NT 4.0 - 386 v21 fast CAS experimental.iso')
    parser.add_argument('--inspect-only', action='store_true')
    args = parser.parse_args()
    result = gather(args.source) if args.inspect_only else build(args.source, args.output)
    print(json.dumps({k:v for k,v in result.items() if k not in ['patches']}, indent=2))
    print('Replacement files:', len(result['patches']), flush=True)
