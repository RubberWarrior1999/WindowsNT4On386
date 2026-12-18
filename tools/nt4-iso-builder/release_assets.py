"""Prepare checked app/delta assets; the original Windows ISO is never included."""
from pathlib import Path
import argparse,hashlib,importlib.metadata,json,platform,sys,zipfile
from verify_exe import verify
from nt4iso.engine import integrated_package,load_profile,package_manifest
NAME='WindowsNT4On386-ISO-Builder-v0.1.0'
def sha(path):
    with path.open('rb')as f:return hashlib.file_digest(f,'sha256').hexdigest()
def source_files(root):
    return [p for p in sorted(root.rglob('*'))if p.is_file()and not set(p.relative_to(root).parts)&{'build','dist','__pycache__','.git'}and p.suffix!='.pyc']
def prepare(root,dist,commit):
    resource=integrated_package(root);package_manifest(resource,load_profile(root))
    exe=dist/(NAME+'-win-x64.exe');proof=verify(exe,dist/'RUNTIME-VERIFICATION.json')
    source=dist/(NAME+'-source.zip')
    with zipfile.ZipFile(source,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=9)as z:
        for p in source_files(root):
            name=p.relative_to(root).as_posix()
            if p.suffix.lower()in {'.iso','.exe','.dll','.sys','.bin','.nt4patch','.zlib'}and p.resolve()!=resource.resolve():raise ValueError('Unexpected non-source asset in source tree: '+name)
            info=zipfile.ZipInfo(name,(2026,12,18,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o100644<<16;z.writestr(info,p.read_bytes())
    usage=dist/'LEEME.txt';usage.write_text((root/'STANDALONE.md').read_text(encoding='utf8'),encoding='utf8')
    versions={n:importlib.metadata.version(n)for n in ['pyinstaller','pyinstaller-hooks-contrib','altgraph','packaging','pefile','pywin32-ctypes','setuptools']}
    result=dict(version='0.1.0',source_commit=commit,host_target='Windows 10/11 x64',python_bundled=sys.version.split()[0],build_versions=versions,compiler_platform=platform.platform(),exe=dict(name=exe.name,bytes=exe.stat().st_size,sha256=sha(exe)),source_zip=dict(name=source.name,bytes=source.stat().st_size,sha256=sha(source)),standalone_verification=proof,integrated_patch=load_profile(root)['package'],Windows_ISO_included=False,only_original_ISO_input_required=True,guest_compatibility='Retained Workstation v25 profile only; no new guest boot or clean install.',other_editions='Server, Enterprise and Terminal Server pending media and validation.')
    with (dist/'BUILD-INFO.json').open('x',encoding='utf8')as f:json.dump(result,f,indent=2);f.write('\n')
    assets=[exe,source,usage,dist/'BUILD-INFO.json',dist/'RUNTIME-VERIFICATION.json',dist/'THIRD-PARTY-NOTICES.txt']
    with (dist/'SHA256SUMS.txt').open('x',encoding='utf8',newline='\n')as f:
        for p in assets:f.write(sha(p)+'  '+p.name+'\n')
    print(json.dumps(result));return result
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--dist-dir',type=Path,required=True);p.add_argument('--commit',required=True);a=p.parse_args();prepare(Path(__file__).resolve().parent,a.dist_dir.resolve(),a.commit)
