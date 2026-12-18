"""Read-only extraction of vendor S3 files from retained ISO into v50."""
from v50_common import *
import io
import ctypes
import pycdlib


def main():
    iso = ROOT.parent/'Windows NT 4.0 - 386 v25 boolean contexts experimental.iso'
    cd = pycdlib.PyCdlib()
    cd.open(str(iso))
    found = {}
    for directory, _, files in cd.walk(joliet_path='/'):
        for name in files:
            if name.lower() in ['s3.sy_', 's3.dl_', 's3.sys', 's3.dll', 'display.inf']:
                stream = io.BytesIO()
                source = directory.rstrip('/')+'/'+name
                cd.get_file_from_iso_fp(stream,joliet_path=source)
                found[name.lower()] = (source, stream.getvalue())
    cd.close()
    decompress = ctypes.WinDLL('setupapi').SetupDecompressOrCopyFileW
    decompress.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_void_p]
    decompress.restype = ctypes.c_uint
    rows = []
    for name, (source, raw) in sorted(found.items()):
        original = OUT/'display-source'/name
        put(original, raw)
        if name in ['s3.sy_', 's3.dl_']:
            dest = OUT/'display-source'/('s3.sys' if name.endswith('sy_') else 's3.dll')
            if not dest.exists():
                assert decompress(str(original),str(dest),None)==0
        else:
            dest = original
        rows.append(dict(ISO_path=source,compressed_sha256=sha(original),file=str(dest),sha256=sha(dest)))
    assert (OUT/'display-source/s3.sys').exists() and (OUT/'display-source/s3.dll').exists()
    emit('display-source.json',dict(ISO=str(iso),ISO_sha256=sha(iso),files=rows,ISO_modified=False))
    print('Display sources extracted:',[(r['ISO_path'],r['file'])for r in rows],flush=True)


if __name__ == '__main__':
    main()
