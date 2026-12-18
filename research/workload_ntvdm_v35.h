__declspec(dllexport) volatile DWORD Nt4VdmState[128] __attribute__((aligned(256)));
static BOOL vdm_suite35(void) {
    char system[MAX_PATH],command[MAX_PATH+32],log[MAX_PATH+32];const char exe[]="\\NT4VDM35.EXE ";const char report[]="\\N35SHIMT.LOG";const char modes[]="TGF";
    STARTUPINFOA si;PROCESS_INFORMATION pi;HDESK desktop;DWORD i,j,n,read,values[32];HANDLE h;
    Nt4VdmState[0]=0x35dd0001;n=GetSystemDirectoryA(system,MAX_PATH);if(!n||n>MAX_PATH-32)return FALSE;
    desktop=OpenDesktopA("Default",0,FALSE,DESKTOP_CREATEWINDOW|DESKTOP_READOBJECTS|DESKTOP_WRITEOBJECTS);Nt4VdmState[1]=desktop!=0;
    if(desktop){Nt4VdmState[2]=SetThreadDesktop(desktop);Nt4VdmState[3]=GetLastError();}
    for(j=0;j<3;j++){
        for(i=0;i<n;i++){command[i]=system[i];log[i]=system[i];}for(i=0;i<sizeof(exe);i++)command[n+i]=exe[i];command[n+sizeof(exe)-1]=modes[j];command[n+sizeof(exe)]=0;
        for(i=0;i<sizeof(report);i++)log[n+i]=report[i];log[n+8]=modes[j];DeleteFileA(log);
        for(i=0;i<sizeof(si);i++)((BYTE*)&si)[i]=0;si.cb=sizeof(si);si.lpDesktop="winsta0\\default";si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_SHOW;
        for(i=0;i<sizeof(pi);i++)((BYTE*)&pi)[i]=0;
        Nt4VdmState[4]=j;Nt4VdmState[5]=CreateProcessA(0,command,0,0,FALSE,CREATE_NEW_CONSOLE,0,system,&si,&pi);Nt4VdmState[6]=GetLastError();
        if(Nt4VdmState[5]){DWORD wait=WaitForSingleObject(pi.hProcess,45000);Nt4VdmState[7]=wait;if(wait==WAIT_TIMEOUT)TerminateProcess(pi.hProcess,0x3536);CloseHandle(pi.hThread);CloseHandle(pi.hProcess);}
        h=CreateFileA(log,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,0,OPEN_EXISTING,0,0);
        if(h!=INVALID_HANDLE_VALUE){if(ReadFile(h,values,sizeof(values),&read,0)&&read==sizeof(values))for(i=0;i<32;i++)Nt4VdmState[16+j*32+i]=values[i];CloseHandle(h);}
    }
    for(i=0;i<128;i++)Nt4VdmState[i]=Nt4VdmState[i];Nt4VdmState[0]=0x35ddd00d;return TRUE;
}
