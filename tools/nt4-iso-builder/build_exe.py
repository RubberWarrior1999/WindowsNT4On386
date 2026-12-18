"""Build the standalone Windows x64 GUI; requires pinned build requirements."""
from pathlib import Path
import argparse,importlib.metadata,shutil,subprocess,sys
from nt4iso.engine import integrated_package,load_profile,package_manifest

def main():
    root=Path(__file__).resolve().parent
    p=argparse.ArgumentParser();p.add_argument('--dist-dir',type=Path,default=root/'dist');p.add_argument('--work-dir',type=Path,default=root/'build');a=p.parse_args()
    if sys.platform!='win32':raise ValueError('Compile this Windows application on Windows')
    if importlib.metadata.version('pyinstaller')!='6.22.3':raise ValueError('Install requirements-build.txt in an isolated environment')
    resource=integrated_package(root);package_manifest(resource,load_profile(root))
    work=a.work_dir.resolve();dist=a.dist_dir.resolve();work.mkdir(parents=True,exist_ok=True);dist.mkdir(parents=True,exist_ok=True)
    legal=work/'LICENSES';legal.mkdir(exist_ok=True)
    shutil.copyfile(root/'LICENSE',legal/'PROJECT-MIT.txt')
    shutil.copyfile(Path(sys.base_prefix)/'LICENSE.txt',legal/'CPYTHON.txt')
    tk=list((Path(sys.base_prefix)/'tcl').rglob('license.terms'))
    if not tk:raise ValueError('Tcl/Tk license was not found')
    shutil.copyfile(tk[0],legal/'TCL-TK.txt')
    package=importlib.metadata.distribution('pyinstaller')
    copying=next(package.locate_file(f)for f in package.files if str(f).endswith('licenses/COPYING.txt'))
    shutil.copyfile(copying,legal/'PYINSTALLER-COPYING.txt')
    notices=['# Included runtime licenses\n']
    for f in sorted(legal.iterdir()):notices.extend(['\n\n===== '+f.name+' =====\n',f.read_text(encoding='utf8',errors='replace')])
    (dist/'THIRD-PARTY-NOTICES.txt').write_text(''.join(notices),encoding='utf8')
    command=[sys.executable,'-m','PyInstaller','--noconfirm','--onefile','--windowed','--noupx','--name','WindowsNT4On386-ISO-Builder-v0.1.0-win-x64','--distpath',str(dist),'--workpath',str(work/'pyinstaller'),'--specpath',str(work),'--version-file',str(root/'version_info.txt'),'--add-data',str(root/'profiles')+':profiles','--add-data',str(legal)+':LICENSES',str(root/'build_iso.py')]
    command[-1:-1]=['--add-data',str(root/'resources')+':resources']
    subprocess.run(command,cwd=root,check=True)
if __name__=='__main__':main()
