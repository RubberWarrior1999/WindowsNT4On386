"""Bind workloads to the guest's actual Windows directories, retaining the path error."""
from v51_common import *
from collections import Counter
def main():
    folder=OUT/'SHELL-lifecycle386-r1';j=struct.unpack('<32768I',(folder/'V51LIFE.BIN').read_bytes())
    rows=[j[64+i*16:80+i*16]for i in range(j[1])];assert j[2]==48
    failures=[r for r in rows if r[0]==2 and r[3]&0x80000000]
    successes=[r for r in rows if r[0]==3 and r[7]==1]
    assert len(failures)==48 and len(successes)==24 and all(r[2]in[0,1]for r in failures)
    emit('SHELL-lifecycle-r1-path-negative.json',dict(journal_sha256=sha(folder/'V51LIFE.BIN'),
        error_count=48,failed_parse_calls=48,verified_target_bindings=24,
        HRESULT_counts={hex(k):v for k,v in Counter(r[3]for r in failures).items()},
        cause='Harness assumed C:/WINNT and C:/WINNT/SYSTEM32; use authoritative guest Windows/System directory APIs',
        original_24_successful_C_root_bindings_retained=True,not_classified_as_NT4_patch_regression=True,
        fresh_r4_run_new_evidence='72 actual OS-folder bindings and concurrency, with full heap/stack/generation checks'))
    source=(ROOT/'SHELL_lifecycle_v51_r3.c').read_text()
    needle=' WCHAR*paths[3]={L"C:\\\\WINNT",L"C:\\\\WINNT\\\\SYSTEM32",L"C:\\\\"};DWORD iteration,path;'
    replacement=''' WCHAR windows[64],system[64],root[4];ZeroMemory(windows,sizeof(windows));ZeroMemory(system,sizeof(system));ZeroMemory(root,sizeof(root));DWORD wl=GetWindowsDirectoryW(windows,64),sl=GetSystemDirectoryW(system,64),copy;if(!wl||wl>=32||!sl||sl>=32||windows[1]!=':'){errors++;goto done;}root[0]=windows[0];root[1]=':';root[2]='\\\\';for(copy=0;copy<32;copy++){((WCHAR*)&J[16])[copy]=windows[copy];((WCHAR*)&J[32])[copy]=system[copy];}for(copy=0;copy<4;copy++)((WCHAR*)&J[48])[copy]=root[copy];WCHAR*paths[3]={windows,system,root};DWORD iteration,path;'''
    assert needle in source;source=source.replace(needle,replacement)
    put(ROOT/'SHELL_lifecycle_v51_r4.c',source.encode())
    emit('SHELL-lifecycle-r4-contract.json',dict(parent_sha256=sha(ROOT/'SHELL_lifecycle_v51_r3.c'),
        source_sha256=sha(ROOT/'SHELL_lifecycle_v51_r4.c'),GetWindowsDirectoryW_and_GetSystemDirectoryW=True,
        actual_paths_logged_in_journal_header=True,expected_real_bindings=72,
        no_change_to_SHELL32_object_implementation=True))
    analyzer=(ROOT/'analyze_SHELL_lifecycle_v51.py').read_text().replace("name='SHELL-lifecycle386-r1'","name='SHELL-lifecycle386-r2'")
    analyzer=analyzer.replace("workload_PID=pid,main_TID=main_tid,real_bindings=72", "actual_windows_directory=bytes(raw[16*4:32*4]).decode('utf-16-le').split('\\0')[0],actual_system_directory=bytes(raw[32*4:48*4]).decode('utf-16-le').split('\\0')[0],workload_PID=pid,main_TID=main_tid,real_bindings=72")
    put(ROOT/'analyze_SHELL_lifecycle_v51_r2.py',analyzer.encode())
if __name__=='__main__':main()
