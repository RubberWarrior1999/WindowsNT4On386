from v55_common import *
from build_guest_v55 import build

def main():
    source=(ROOT/'steady_routes_v55.c').read_text().replace('V55BL.BIN','V55B2.BIN').replace('600000','120000')
    save=r'''static BOOL persist55(void){DWORD bytes=0;HANDLE h=CreateFileA("C:\\V55B2.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(h==INVALID_HANDLE_VALUE)return FALSE;BOOL ok=WriteFile(h,J,sizeof(J),&bytes,0)&&bytes==sizeof(J);ok=FlushFileBuffers(h)&&ok;CloseHandle(h);return ok;}
'''
    source=source.replace('void WINAPI entry(void){',save+'void WINAPI entry(void){')
    marker=' if(!cas||!p){J[1]++;goto finish;}';assert source.count(marker)==1
    source=source.replace(marker,marker+'J[2]=0x55cad001;if(!persist55()){J[1]++;goto finish;}')
    start=source.index(' finish:J[2]=0x55cad00d;');end=source.index(' begin55(99);',start)
    source=source[:start]+' finish:J[2]=0x55cad00d;if(!persist55())J[1]++;\n'+source[end:]
    marker='J[5]=GetTickCount();Sleep(120000);J[6]=GetTickCount();';assert source.count(marker)==1
    source=source.replace(marker,'J[5]=GetTickCount();S[32]=J[5];S[33]=120000;Sleep(120000);J[6]=GetTickCount();S[34]=J[6];')
    path=ROOT/'steady_routes_r2_v55.c';put(path,source.encode());record=build(path,OUT/'steady-route-lab-r2');emit('steady-route-build-r2.json',record)
    protocol=read(OUT/'steady-route-predeclared.json');protocol.update(revision=8,source_sha256=sha(path),
        journal='V55B2.BIN',requested_idle_guest_ms=120000,existing_parent_watchdog_guest_ms=240000,
        phases={'0':'boot/untagged','12':'15000ms settle','9':'120000ms harness idle','10':'100 own-operand CAS then3000ms idle','99':'final flush'},
        correction='Prior600000ms interval was censored by unchanged240000ms parent watchdog; keep watchdog and shorten requested interval',
        partial_journal_saved_before_measured_interval=True,interval_start_and_end_mirrored_in_shared_words_32_34=True,
        prior_failed_ten_minute_cohort_preserved=True,no_parent_system_or_reference_module_changed=True)
    emit('steady-route-predeclared-r2.json',protocol)
    waiter=(ROOT/'wait_for_selected_routes_v55.py').read_text().replace("job='selected-route-steady386-r1'","job='selected-route-steady386-r2'")
    waiter=waiter.replace("'steady-route-lab-r1'","'steady-route-lab-r2'").replace("'V55BL.BIN'","'V55B2.BIN'")
    put(ROOT/'wait_for_selected_routes_r2_v55.py',waiter.encode())
    print('Steady r2 built:120s measured idle within unchanged240s watchdog; early partial journal and interval mirrors; no accepted timing campaign repeated',flush=True)

if __name__=='__main__':main()
