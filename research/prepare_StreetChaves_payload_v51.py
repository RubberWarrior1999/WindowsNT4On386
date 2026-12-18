"""Use built-in CAB tooling and NT4 SetupAPI; avoid a new FAT/LFN writer."""
from v51_common import *
from storage_v51 import preflight,lower_own_priority
import subprocess
import ctypes as C
from ctypes import wintypes as W

class InCab(C.Structure):
    _fields_=[('NameInCabinet',C.c_char_p),('FileSize',W.DWORD),('Win32Error',W.DWORD),
              ('DosDate',W.WORD),('DosTime',W.WORD),('DosAttribs',W.WORD),('FullTargetName',C.c_char*260)]
class FilePaths(C.Structure):
    _fields_=[('Target',C.c_char_p),('Source',C.c_char_p),('Win32Error',W.UINT),('Flags',W.DWORD)]

def main():
    lower_own_priority();source=read(OUT/'StreetChaves-NT4-compatibility-preflight.json');assert source['all_static_imports_present']
    files=[dict(source=source['source_application'],relative='CHAVES.EXE',sha256=source['application_sha256'],bytes=Path(source['source_application']).stat().st_size)]
    files.extend(r for r in source['assets']if Path(r['relative']).name.lower()!='thumbs.db')
    for row in files:assert sha(row['source'])==row['sha256']
    total=sum(r['bytes']for r in files);budget=preflight(total*2+10_000_000,large=True)
    folder=OUT/'Street-payload-r1';folder.mkdir(parents=True,exist_ok=True);cab=folder/'V51APP.CAB'
    lines=['.OPTION EXPLICIT','.Set CabinetNameTemplate=V51APP.CAB',f'.Set DiskDirectoryTemplate={folder}',
        f'.Set InfFileName={folder}/setup.inf',f'.Set RptFileName={folder}/setup.rpt',
        '.Set Cabinet=on','.Set Compress=on','.Set CompressionType=MSZIP','.Set MaxDiskSize=0','.Set MaxCabinetSize=0']
    prior=None
    for row in files:
        relative=Path(row['relative']);parent=str(relative.parent)
        if parent!=prior:lines.append('.Set DestinationDir='+(''if parent=='.'else parent));prior=parent
        lines.append('"'+row['source']+'" "'+relative.name+'"')
    ddf=folder/'payload.ddf';put(ddf,('\r\n'.join(lines)+'\r\n').encode('mbcs'))
    assert not cab.exists(),'New payload revision required'
    proc=subprocess.run(['C:/Windows/System32/makecab.exe','/F',str(ddf)],cwd=folder,capture_output=True,
        creationflags=subprocess.CREATE_NO_WINDOW|subprocess.BELOW_NORMAL_PRIORITY_CLASS)
    put(folder/'makecab.log',proc.stdout+proc.stderr);assert proc.returncode==0,(proc.returncode,proc.stdout[-1200:],proc.stderr[-1200:])
    expected={str(Path(r['relative'])).casefold():r for r in files};verified=[];errors=[];scratch=folder/'verify-one-file-at-a-time';scratch.mkdir()
    def bounded(relative):
        path=(scratch/relative).resolve();assert path.is_relative_to(scratch.resolve())and path!=scratch.resolve();return path
    CALLBACK=C.WINFUNCTYPE(W.UINT,C.c_void_p,W.UINT,C.c_size_t,C.c_size_t)
    @CALLBACK
    def callback(context,notification,p1,p2):
        try:
            if notification==0x11:
                info=C.cast(p1,C.POINTER(InCab)).contents;relative=info.NameInCabinet.decode('mbcs');key=str(Path(relative)).casefold()
                assert key in expected,('Unexpected CAB member',relative)
                target=bounded(relative);target.parent.mkdir(parents=True,exist_ok=True);assert not target.exists()
                info.FullTargetName=str(target).encode('mbcs');return 1
            if notification==0x13:
                info=C.cast(p1,C.POINTER(FilePaths)).contents;assert info.Win32Error==0,info.Win32Error
                path=Path(info.Target.decode('mbcs')).resolve();assert path.is_relative_to(scratch.resolve())
                relative=str(path.relative_to(scratch.resolve()));row=expected[relative.casefold()]
                assert path.stat().st_size==row['bytes']and sha(path)==row['sha256'],relative
                verified.append(dict(relative=relative,bytes=row['bytes'],sha256=row['sha256']))
                # Only this verified disposable duplicate is removed. The CAB,
                # application, original assets and verification hashes remain.
                path.unlink();return 0
            return 0
        except BaseException as error:errors.append(repr(error));return 0
    setup=C.WinDLL('setupapi',use_last_error=True);api=setup.SetupIterateCabinetA
    api.argtypes=[C.c_char_p,W.DWORD,CALLBACK,C.c_void_p];api.restype=W.BOOL
    ok=api(str(cab).encode('mbcs'),0,callback,None)
    assert ok and not errors and len(verified)==len(files),(C.get_last_error(),errors,len(verified),len(files))
    for directory in sorted([p for p in scratch.rglob('*')if p.is_dir()],key=lambda p:len(p.parts),reverse=True):
        assert directory.resolve().is_relative_to(scratch.resolve());directory.rmdir()
    scratch.rmdir()
    emit('StreetChaves-payload.json',dict(source_application_sha256=source['application_sha256'],
        cabinet=str(cab),cabinet_sha256=sha(cab),cabinet_bytes=cab.stat().st_size,expanded_bytes=total,
        files=verified,files_count=len(files),all_extracted_bytes_SHA256_verified=True,
        host_extraction_peak_limited_to_one_member=True,only_verified_temporary_duplicates_deleted=True,
        protected_or_unique_files_deleted=0,source_files_unchanged=True,
        preflight=budget,downloaded_media=False,original_game_or_protection_modified=False,
        transport='Local built-in MakeCAB; original NT4 SetupIterateCabinet available',
        decision='Verified bounded application payload ready for a private functional launch; compatibility not yet declared'))
    emit('StreetChaves-cab-files.json',[dict(guest='/WINNT/SYSTEM32/V51APP.CAB',source=str(cab),sha256=sha(cab))])
    print('Verified Street Chaves payload:',len(files),'members;',total,'expanded bytes;',cab.stat().st_size,'CAB bytes; no retained extraction duplicates',flush=True)
if __name__=='__main__':main()
