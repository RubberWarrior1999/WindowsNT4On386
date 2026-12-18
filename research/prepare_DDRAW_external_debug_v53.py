"""Observe first-chance events before DDRAW's existing SEH, without changing it."""
from v53_common import *
from build_guest_v53 import build
CONTROLLER=r'''
static BOOL has53(const char*s,const char*q){for(DWORD n=0;s[n];n++){DWORD k=0;while(q[k]&&s[n+k]==q[k])k++;if(!q[k])return TRUE;}return FALSE;}
static BOOL remote53(HANDLE process,const void*data,DWORD n){DWORD previous,ignored,done=0;if(!VirtualProtectEx(process,(void*)base53,n,PAGE_EXECUTE_READWRITE,&previous))return FALSE;BOOL a=WriteProcessMemory(process,(void*)base53,data,n,&done);BOOL b=FlushInstructionCache(process,(void*)base53,n);BOOL c=VirtualProtectEx(process,(void*)base53,n,previous,&ignored);return a&&b&&c&&done==n;}
static void save_debug53(void){J[0]=0x53dbda7a;J[1]=records;J[2]=errors;file53("C:\\V53DBG.BIN",J,sizeof(J));}
static BOOL get53(HANDLE thread,CONTEXT*c){ZeroMemory(c,sizeof(*c));c->ContextFlags=CONTEXT_FULL;return GetThreadContext(thread,c);}
void WINAPI entry(void){if(has53(GetCommandLineA(),"--D53CHILD")){child53();return;}HANDLE map=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!map)ExitProcess(0x53db0001);S=(volatile DWORD*)MapViewOfFileEx(map,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x53db0002);S[1]=5350;S[2]=0;SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);save_debug53();char exe[MAX_PATH],command[MAX_PATH+32];GetModuleFileNameA(0,exe,MAX_PATH);lstrcpyA(command,"\"");lstrcatA(command,exe);lstrcatA(command,"\" --D53CHILD");STARTUPINFOA startup;PROCESS_INFORMATION process;ZeroMemory(&startup,sizeof(startup));ZeroMemory(&process,sizeof(process));startup.cb=sizeof(startup);BOOL created=CreateProcessA(exe,command,0,0,FALSE,DEBUG_ONLY_THIS_PROCESS,0,0,&startup,&process);note53(30,created,process.dwProcessId,process.dwThreadId,GetLastError(),0,0,0);save_debug53();if(!created){errors++;goto finished;}DWORD started=GetTickCount(),initial_break=0,exited=0;
 while(!exited&&GetTickCount()-started<120000){DEBUG_EVENT event;ZeroMemory(&event,sizeof(event));if(!WaitForDebugEvent(&event,1000))continue;DWORD action=DBG_CONTINUE;
  if(event.dwDebugEventCode==CREATE_PROCESS_DEBUG_EVENT){if(event.u.CreateProcessInfo.hFile)CloseHandle(event.u.CreateProcessInfo.hFile);if(event.u.CreateProcessInfo.hThread!=process.hThread)CloseHandle(event.u.CreateProcessInfo.hThread);if(event.u.CreateProcessInfo.hProcess!=process.hProcess)CloseHandle(event.u.CreateProcessInfo.hProcess);}
  else if(event.dwDebugEventCode==CREATE_THREAD_DEBUG_EVENT){if(event.u.CreateThread.hThread)CloseHandle(event.u.CreateThread.hThread);}
  else if(event.dwDebugEventCode==LOAD_DLL_DEBUG_EVENT){if(event.u.LoadDll.hFile)CloseHandle(event.u.LoadDll.hFile);}
  else if(event.dwDebugEventCode==EXCEPTION_DEBUG_EVENT){EXCEPTION_DEBUG_INFO*info=&event.u.Exception;EXCEPTION_RECORD*r=&info->ExceptionRecord;DWORD code=r->ExceptionCode;CONTEXT c;BOOL own_main=event.dwThreadId==process.dwThreadId;case53=S[83];arm53=S[84];base53=S[82];
   if(code==EXCEPTION_BREAKPOINT&&own_main&&S[85]in_DO_NOT_USE){action=DBG_EXCEPTION_NOT_HANDLED;}
   else if(code==EXCEPTION_BREAKPOINT&&own_main&&(S[85]==1||S[85]==3)){
    BYTE actual[5];DWORD n=0;BOOL read=ReadProcessMemory(process.hProcess,(void*)base53,actual,5,&n);DWORD p=note53(20,case53,arm53,S[85],read,n,base53,info->dwFirstChance);for(DWORD k=0;k<5;k++){((BYTE*)&J[p+24])[k]=actual[k];if(!read||n!=5||actual[k]!=(arm53?new53[k]:old53[k]))errors++;}
    if(S[85]==1){BYTE breakpoint=0xcc;if(!remote53(process.hProcess,&breakpoint,1))errors++;S[85]=2;steps53=0;}
   }
   else if(code==EXCEPTION_BREAKPOINT&&own_main&&(DWORD)r->ExceptionAddress==base53&&S[85]==2){if(!get53(process.hThread,&c)){errors++;action=DBG_EXCEPTION_NOT_HANDLED;}else{context53(&c,initial53);DWORD p=note53(1,case53,arm53,c.Eip,code,(DWORD)r->ExceptionAddress,info->dwFirstChance,0);for(DWORD k=0;k<9;k++)J[p+8+k]=initial53[k];BYTE first=arm53?new53[0]:old53[0];if(!remote53(process.hProcess,&first,1))errors++;c.Eip=base53;c.EFlags|=0x100;if(!SetThreadContext(process.hThread,&c))errors++;S[86]++;}}
   else if(code==EXCEPTION_SINGLE_STEP&&own_main&&S[85]==2){if(!get53(process.hThread,&c)){errors++;action=DBG_EXCEPTION_NOT_HANDLED;}else{DWORD values[9];context53(&c,values);DWORD expected=base53+(steps53?5:3);DWORD p=note53(2,case53,arm53,steps53,c.Eip,expected,code,info->dwFirstChance);for(DWORD k=0;k<9;k++)J[p+8+k]=values[k];if(c.Eip!=expected)errors++;steps53++;S[87]++;if(steps53==2){c.EFlags&=~0x100;S[85]=0;}else c.EFlags|=0x100;if(!SetThreadContext(process.hThread,&c))errors++;}}
   else if((code==EXCEPTION_ACCESS_VIOLATION||code==EXCEPTION_GUARD_PAGE)&&own_main&&S[85]==3){if(!get53(process.hThread,&c)){errors++;action=DBG_EXCEPTION_NOT_HANDLED;}else{DWORD values[9];context53(&c,values);DWORD p=note53(5,case53,arm53,code,c.Eip,r->NumberParameters,r->NumberParameters?r->ExceptionInformation[0]:0,r->NumberParameters>1?r->ExceptionInformation[1]:0);for(DWORD k=0;k<9;k++)J[p+8+k]=values[k];J[p+17]=c.Eip;J[p+18]=code;J[p+19]=r->ExceptionFlags;J[p+20]=r->NumberParameters?r->ExceptionInformation[0]:0;J[p+21]=r->NumberParameters>1?r->ExceptionInformation[1]:0;DWORD ignored;if(!VirtualProtectEx(process.hProcess,(void*)S[90],4096,S[91],&ignored)){errors++;action=DBG_EXCEPTION_NOT_HANDLED;}else{S[88]++;S[85]=0;}}}
   else if(code==EXCEPTION_BREAKPOINT&&!initial_break){initial_break=1;note53(31,(DWORD)r->ExceptionAddress,event.dwThreadId,info->dwFirstChance,0,0,0,0);}
   else{note53(9,case53,arm53,code,(DWORD)r->ExceptionAddress,info->dwFirstChance,event.dwThreadId,0);action=DBG_EXCEPTION_NOT_HANDLED;}
  }
  else if(event.dwDebugEventCode==EXIT_PROCESS_DEBUG_EVENT){exited=1;J[7]=event.u.ExitProcess.dwExitCode;note53(32,J[7],S[96],S[97],0,0,0,0);if(J[7])errors+=J[7];}
  if(!ContinueDebugEvent(event.dwProcessId,event.dwThreadId,action)){errors++;break;}save_debug53();
 }
 if(!exited){errors++;TerminateProcess(process.hProcess,0x53dbdead);WaitForSingleObject(process.hProcess,5000);}CloseHandle(process.hThread);CloseHandle(process.hProcess);
 finished:J[3]=0x53dbd00d;J[4]=S[82]-0x1b17c;J[5]=S[82];J[6]=S[98];save_debug53();S[11]=errors;S[2]=errors?0x43b0bad0:0x43b0d00d;S[1]=5395;Sleep(5000);ExitProcess(errors);}
'''
def main():
    parent=ROOT/'DDRAW_debug_r4_v53.c';text=parent.read_text(encoding='utf-8')
    replacements=[('void WINAPI entry(void)','static void WINAPI child53(void)'),
      ('LPTOP_LEVEL_EXCEPTION_FILTER previous_filter=SetUnhandledExceptionFilter(filter53);',''),
      ('SetUnhandledExceptionFilter(previous_filter);',''),
      ('[8192]','[16384]'),
      ('for(case53=0;case53<3;case53++){DWORD w=17+case53*24,h=13+case53*4;',
       'for(case53=0;case53<4;case53++){DWORD w=case53==3?65:17+case53*24,h=case53==3?65:13+case53*4;'),
      ('for(arm53=0;arm53<2;arm53++){J[3]','if(case53<3)for(arm53=0;arm53<2;arm53++){J[3]'),
      ('if(case53==0)for(DWORD fault','if(case53==3)for(DWORD fault'),
      ('case53=case53>=100?0:case53','case53=case53>=100?3:case53'),
      ('BOOL eligible=mbi.AllocationBase==l.lpSurface&&mbi.State==MEM_COMMIT&&(mbi.Type==MEM_MAPPED||mbi.Type==MEM_PRIVATE);',
       'DWORD faultPage=((DWORD)l.lpSurface+4095)&~4095U;BOOL eligible=faultPage>=(DWORD)l.lpSurface&&faultPage+4096<=(DWORD)l.lpSurface+l.lPitch*h&&mbi.State==MEM_COMMIT&&(mbi.Type==MEM_MAPPED||mbi.Type==MEM_PRIVATE);'),
      ('VirtualProtect(l.lpSurface,1,','VirtualProtect((void*)faultPage,4096,'),
      ('protected53=l.lpSurface;restore53=old_protect;faults53=0;mode53=3;',
       'protected53=(void*)faultPage;restore53=old_protect;faults53=0;S[80]=0x53dbb001;S[82]=base53;S[83]=case53;S[84]=arm53;S[88]=0;S[90]=faultPage;S[91]=old_protect;S[85]=3;DebugBreak();'),
      ('DWORD last=GetLastError(),ignored;mode53=0;','DWORD last=GetLastError(),ignored;faults53=S[88];mode53=0;'),
      ('BYTE breakpoint=0xcc;if(!bytes53(&breakpoint,1)){errors++;continue;}mode53=1;steps53=bps53=0;',
       'S[80]=0x53dbb001;S[82]=base53;S[83]=case53;S[84]=arm53;S[86]=0;S[87]=0;S[85]=1;DebugBreak();'),
      ('DWORD last=GetLastError(),finished_mode=mode53;mode53=0;',
       'DWORD last=GetLastError(),finished_mode=S[85];steps53=S[87];bps53=S[86];mode53=0;'),
      ('J[4]=module53;J[5]=base53;J[6]=size53;','J[4]=module53;J[5]=base53;J[6]=size53;S[98]=size53;'),
      ('S[11]=errors;S[2]=errors?0x43b0bad0:0x43b0d00d;S[1]=5395;Sleep(5000);ExitProcess(errors);',
       'S[96]=errors;S[97]=records;S[1]=5390;ExitProcess(errors);')]
    for old,new in replacements:assert text.count(old)>=1,(old,text.count(old));text=text.replace(old,new)
    controller=CONTROLLER.replace('   if(code==EXCEPTION_BREAKPOINT&&own_main&&S[85]in_DO_NOT_USE){action=DBG_EXCEPTION_NOT_HANDLED;}\n   else if(', '   if(')
    assert 'in_DO_NOT_USE'not in controller
    source=ROOT/'DDRAW_external_debug_v53.c';put(source,(text+'\n'+controller).encode())
    emit('DDRAW-external-debug-build.json',build(source,OUT/'DDRAW-external-debug-lab-r1'))
    emit('DDRAW-debug-r3-classification.json',dict(completed=True,actual_surfaces_created=True,live_buffer_provenance_recorded=True,
      target_breakpoints_intercepted_by_DDRAW_SEH=True,API_HRESULT='0x88760037 (DDERR_EXCEPTION)',
      ordinary_arithmetic_comparison_not_executed=True,guest_errors=6,
      fault_probe_safely_skipped_on_heap_arena_metadata_risk=True,
      new_method='Own-child native debugger first-chance events, preserving DDRAW SEH; faults on a full interior page of a larger live pixel allocation.',
      source_and_all_raw_results_preserved=True,runtime_sha256=sha(OUT/'DDRAW-debug386-r3-result.json')))
    emit('DDRAW-external-debug-predeclared.json',dict(source_sha256=sha(source),
      debug_scope='Only a child created by this diagnostic with DEBUG_ONLY_THIS_PROCESS',
      first_chance_before_native_SEH=True,no_native_SEH_modified=True,no_external_process_targeted=True,
      loaded_window_bytes_read_back=True,normal_pairs=3,breakpoints=6,single_steps=12,
      normal_sizes=[[17,13],[41,17],[65,21]],fault_surface_size=[65,65],
      fault_page_entirely_inside_live_pixel_payload=True,parent_restores_permission_and_retries_same_instruction=True,
      raw_context_fields=14,controller_journal='V53DBG.BIN',child_journal='V53DD.BIN',pixels='V53DPX.BIN',
      one_Virtual_NT4_machine=True,no_system_DDRAW_file_patch=True,profile='Authorized Performance-R53'))
    print('First-chance own-child debugger built; native SEH stays unchanged',flush=True)
if __name__=='__main__':main()
