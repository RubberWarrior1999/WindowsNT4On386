/* Standalone console owner: never attach a console to WINLOGON itself. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0400
#include <windows.h>
#include <vdmdbg.h>
static DWORD state[32];static char report[]="N35SHIMT.LOG";
static void publish(void){DWORD n;HANDLE h=CreateFileA(report,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(h!=INVALID_HANDLE_VALUE){WriteFile(h,state,sizeof(state),&n,0);FlushFileBuffers(h);CloseHandle(h);}}
void WINAPI entry(void){
    char *cmd=GetCommandLineA(),mode='T',app[32],log[32];DWORD i,n,got,code=0;BYTE stage=0;HANDLE output,child;STARTUPINFOA si;PROCESS_INFORMATION pi;COORD size;
    BOOL(WINAPI *display)(HANDLE,DWORD,COORD*);
    for(i=0;cmd[i];i++)if(cmd[i]==' ' && (cmd[i+1]=='T'||cmd[i+1]=='G'||cmd[i+1]=='F'))mode=cmd[i+1];report[7]=mode;state[0]=0x35cd0001;state[1]=1;state[2]=mode;publish();
    for(i=0;i<sizeof(si);i++)((BYTE*)&si)[i]=0;si.cb=sizeof(si);for(i=0;i<sizeof(pi);i++)((BYTE*)&pi)[i]=0;
    output=GetStdHandle(STD_OUTPUT_HANDLE);state[3]=(DWORD)output;display=(void*)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"),"SetConsoleDisplayMode");state[4]=display!=0;
    if(mode=='F' && display){state[5]=display(output,1,&size);state[6]=GetLastError();}state[1]=2;publish();
    {const char *a=mode=='T'?"N35TEXT.COM":"N35GFX.COM",*b=mode=='T'?"N35TEXT.LOG":"N35GFX.LOG";for(i=0;a[i];i++)app[i]=a[i];app[i]=0;for(i=0;b[i];i++)log[i]=b[i];log[i]=0;}
    DeleteFileA(log);state[7]=CreateProcessA(0,app,0,0,FALSE,0,0,0,&si,&pi);state[8]=GetLastError();state[1]=3;publish();
    if(state[7]){
        state[9]=pi.dwProcessId;
        for(i=0;i<120;i++){
            HANDLE h=CreateFileA(log,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,0,OPEN_EXISTING,0,0);
            if(h!=INVALID_HANDLE_VALUE){if(ReadFile(h,&stage,1,&got,0)&&got==1)state[10]=stage;CloseHandle(h);}
            if(state[10]>=(mode=='T'?2:4))break;
            state[11]=WaitForSingleObject(pi.hProcess,250);if(state[11]==WAIT_OBJECT_0){GetExitCodeProcess(pi.hProcess,&code);state[12]=code;break;}
        }
        /* The process can finish during the wait; reread its final log before
           classifying it. This avoids a false failure for fast text programs. */
        {HANDLE h=CreateFileA(log,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,0,OPEN_EXISTING,0,0);if(h!=INVALID_HANDLE_VALUE){if(ReadFile(h,&stage,1,&got,0)&&got==1)state[10]=stage;CloseHandle(h);}}
        if(state[10]<(mode=='T'?2:4) && WaitForSingleObject(pi.hProcess,0)==WAIT_TIMEOUT){
            CONTEXT ctx;char file[]="N35CTXG.BIN";BYTE instruction[32];HANDLE h;DWORD suspend,readbytes=0;void *pc;
            for(n=0;n<sizeof(ctx);n++)((BYTE*)&ctx)[n]=0;ctx.ContextFlags=CONTEXT_FULL;suspend=SuspendThread(pi.hThread);state[16]=suspend;
            if(suspend!=0xffffffff){
                state[30]=GetThreadContext(pi.hThread,&ctx);state[31]=GetLastError();state[17]=ctx.Eip;state[18]=ctx.SegCs;state[19]=ctx.EFlags;
                state[20]=ctx.Eax;state[21]=ctx.Ebx;state[22]=ctx.Ecx;state[23]=ctx.Edx;state[24]=ctx.Esi;state[25]=ctx.Edi;state[26]=ctx.Ebp;state[27]=ctx.Esp;state[28]=ctx.SegDs;state[29]=ctx.SegEs;
                pc=(void*)((ctx.EFlags&0x20000)?((ctx.SegCs<<4)+(ctx.Eip&65535)):ctx.Eip);ReadProcessMemory(pi.hProcess,pc,instruction,sizeof(instruction),&readbytes);file[6]=mode;
                h=CreateFileA(file,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(h!=INVALID_HANDLE_VALUE){WriteFile(h,&ctx,sizeof(ctx),&got,0);WriteFile(h,&readbytes,4,&got,0);if(readbytes)WriteFile(h,instruction,readbytes,&got,0);FlushFileBuffers(h);CloseHandle(h);}ResumeThread(pi.hThread);
                {HMODULE module=LoadLibraryA("VDMDBG.DLL");BOOL(WINAPI *getvdm)(HANDLE,HANDLE,LPVDMCONTEXT);VDMCONTEXT vdm;DWORD result[3],vdm_suspend;char dump[]="N35VDMG.BIN";
                 getvdm=module?(void*)GetProcAddress(module,"VDMGetThreadContext"):0;for(n=0;n<sizeof(vdm);n++)((BYTE*)&vdm)[n]=0;vdm.ContextFlags=VDMCONTEXT_FULL;
                 vdm_suspend=SuspendThread(pi.hThread);result[2]=vdm_suspend;result[0]=(getvdm&&vdm_suspend!=0xffffffff)?getvdm(pi.hProcess,pi.hThread,&vdm):0;result[1]=GetLastError();if(vdm_suspend!=0xffffffff)ResumeThread(pi.hThread);dump[6]=mode;h=CreateFileA(dump,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
                 if(h!=INVALID_HANDLE_VALUE){WriteFile(h,result,sizeof(result),&got,0);WriteFile(h,&vdm,sizeof(vdm),&got,0);FlushFileBuffers(h);CloseHandle(h);}}
            }
            state[13]=1;TerminateProcess(pi.hProcess,0x3535);
        }
        CloseHandle(pi.hThread);CloseHandle(pi.hProcess);
    }
    if(mode=='F' && display){state[14]=display(output,2,&size);state[15]=GetLastError();}
    state[1]=4;state[0]=state[10]>=(mode=='T'?2:4)?0x35cdd00d:0x35cdbad0;publish();ExitProcess(state[0]==0x35cdd00d?0:0x3535);
}
