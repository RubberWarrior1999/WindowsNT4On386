from v54_common import *
import subprocess,ctypes
BIN=ROOT.parent/'86box-ezra-local/deps/ucrt64/bin'

def build(source, lab):
    lab.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, PATH=str(BIN)+';'+os.environ.get('PATH', ''))
    ctypes.windll.kernel32.SetErrorMode(3)
    def run(args, name):
        result = subprocess.run([str(a) for a in args], env=env, capture_output=True)
        put(lab/name, result.stdout+result.stderr)
        assert result.returncode == 0, (name, result.stderr.decode(errors='replace'))
        return result.stdout.decode()
    flags = ['-m32', '-march=i386', '-mno-sse', '-mno-mmx', '-O2', '-ffreestanding',
             '-fno-builtin', '-fno-stack-protector', '-fno-asynchronous-unwind-tables', '-fno-unwind-tables']
    obj = lab/'work.obj'
    run([BIN/'gcc.exe']+flags+['-c', source, '-o', obj], 'compile.txt')
    symbols = [line.split()[-1] for line in run([BIN/'nm.exe', '-u', obj], 'undefined.txt').splitlines()]
    assert all(s.startswith('__imp__') for s in symbols), symbols
    remaining = {s[7:] for s in symbols}
    libs, used = [], {}
    for module in ['kernel32.dll', 'gdi32.dll', 'user32.dll', 'advapi32.dll', 'comctl32.dll', 'comdlg32.dll']:
        image = REF/'sources'/module
        if not image.exists():
            image = REF/'consumer-images'/module
        if not image.exists():
            image = ROOT/'performance-v51/sources'/module
        if not image.exists():
            raise FileNotFoundError('No preserved provider reference: '+module)
        if not image.exists():
            from inspect_installed_boot import FAT16
            disk = PREV/'windows/am386-dx40-performance-v49representativeon-B4/vm/disk-cas-lab.img'
            fs = FAT16(disk)
            try:
                raw = fs.content('/WINNT/SYSTEM32/'+module.upper())
            finally:
                fs.close()
            image = OUT/'sources'/module
            put(image, raw)
        exports = {e.name.decode() for e in pe(image.read_bytes()).DIRECTORY_ENTRY_EXPORT.symbols if e.name}
        matched = sorted(n for n in remaining if n.split('@')[0] in exports)
        remaining.difference_update(matched)
        definition = lab/(module+'.def')
        put(definition, ('LIBRARY '+module+'\nEXPORTS\n'+'\n'.join(matched)+'\n').encode())
        lib = lab/(module+'.a')
        run([BIN/'dlltool.exe', '-m', 'i386', '--as-flags=--32', '-k', '-d', definition, '-l', lib, '-D', module], module+'-link.txt')
        libs.append(lib)
        used[module] = matched
    assert not remaining, remaining
    exe = lab/'U43LAB.EXE'
    run([BIN/'gcc.exe']+flags+['-nostdlib', '-Wl,--entry,_entry@0', '-Wl,--subsystem,windows',
        '-Wl,--image-base,0x61000000', '-Wl,--disable-dynamicbase,--disable-nxcompat',
        '-Wl,--major-subsystem-version,4,--minor-subsystem-version,0,--major-os-version,4', obj]+libs+['-o', exe], 'link.txt')
    record = dict(source=str(source), source_sha256=sha(source), exe_sha256=sha(exe),
                  imports_verified=used, CPU='i386', compiler=str(BIN/'gcc.exe'), CRT=False)
    put(lab/'build.json', (json.dumps(record, indent=2)+'\n').encode())
    return record

if __name__=='__main__':print(build(Path(sys.argv[1]).resolve(),OUT/sys.argv[2]),flush=True)
