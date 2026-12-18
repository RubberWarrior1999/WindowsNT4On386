/* Target USER32's modal-dialog layout; every dialog closes itself in guest. */
__declspec(dllexport) volatile DWORD Nt4User36[64] __attribute__((aligned(256)));
static void CALLBACK close36(HWND window,UINT msg,UINT id,DWORD tick) {
    (void)msg;(void)tick;KillTimer(window,id);Nt4User36[3]++;EndDialog(window,IDOK);
}
static LRESULT CALLBACK cbt36(int code,WPARAM wp,LPARAM lp) {
    if(code==HCBT_ACTIVATE){Nt4User36[2]++;if(!SetTimer((HWND)wp,0x3636,30,close36))Nt4User36[4]=GetLastError();}
    return CallNextHookEx(0,code,wp,lp);
}
static BOOL user36(void) {
    DWORD i,j;HHOOK hook;HDESK desktop;static char text[4096];int result;RECT saved,small;BOOL got;
    Nt4User36[0]=0x36000001;
    desktop=OpenDesktopA("Default",0,FALSE,DESKTOP_CREATEWINDOW|DESKTOP_READOBJECTS|DESKTOP_WRITEOBJECTS|DESKTOP_HOOKCONTROL);
    Nt4User36[5]=desktop!=0;if(desktop)Nt4User36[6]=SetThreadDesktop(desktop);
    hook=SetWindowsHookExA(WH_CBT,cbt36,GetModuleHandleA("NT4PERF.DLL"),GetCurrentThreadId());if(!hook){Nt4User36[4]=GetLastError();return FALSE;}
    got=SystemParametersInfoA(SPI_GETWORKAREA,0,&saved,0);Nt4User36[14]=got;
    for(i=0;i<12;i++) {
        DWORD length=(i%4==0)?12:(i%4==1)?512:(i%4==2)?1536:3072;
        if(got){small=saved;if(i>=4){small.right=small.left+320;small.bottom=small.top+((i<8)?160:80);}Nt4User36[15]=SystemParametersInfoA(SPI_SETWORKAREA,0,&small,0);}
        for(j=0;j<length;j++)text[j]=(j%8==7)?'\n':'A'+j%26;text[length]=0;
        Nt4User36[7]=i;result=MessageBoxA(0,text,"NT4 v37 branch-directed layout",MB_OK|((i%3==0)?MB_ICONINFORMATION:(i%3==1)?MB_ICONWARNING:0));
        Nt4User36[8]=result;if(result!=IDOK){if(got)SystemParametersInfoA(SPI_SETWORKAREA,0,&saved,0);UnhookWindowsHookEx(hook);return FALSE;}Nt4User36[1]++;
    }
    if(got)Nt4User36[16]=SystemParametersInfoA(SPI_SETWORKAREA,0,&saved,0);
    UnhookWindowsHookEx(hook);Nt4User36[0]=0x3600d00d;return TRUE;
}
static BOOL text36(void) {
    STARTUPINFOA si;PROCESS_INFORMATION pi;char path[MAX_PATH],cmd[MAX_PATH+24];const char exe[]="\\NT4VDM35.EXE T";DWORD i,n,code=0;
    n=GetSystemDirectoryA(path,MAX_PATH);if(!n||n>MAX_PATH-24)return FALSE;
    for(i=0;i<n;i++)cmd[i]=path[i];for(i=0;i<sizeof(exe);i++)cmd[n+i]=exe[i];
    for(i=0;i<sizeof(si);i++)((BYTE*)&si)[i]=0;si.cb=sizeof(si);si.lpDesktop="winsta0\\default";
    for(i=0;i<sizeof(pi);i++)((BYTE*)&pi)[i]=0;
    Nt4User36[10]=CreateProcessA(0,cmd,0,0,FALSE,CREATE_NEW_CONSOLE,0,path,&si,&pi);if(!Nt4User36[10]){Nt4User36[11]=GetLastError();return FALSE;}
    Nt4User36[12]=WaitForSingleObject(pi.hProcess,45000);if(Nt4User36[12]==WAIT_TIMEOUT)TerminateProcess(pi.hProcess,0x3636);
    GetExitCodeProcess(pi.hProcess,&code);Nt4User36[13]=code;CloseHandle(pi.hThread);CloseHandle(pi.hProcess);return Nt4User36[12]==WAIT_OBJECT_0&&code==0;
}
