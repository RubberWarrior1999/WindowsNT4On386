__declspec(dllexport) volatile DWORD Nt4V43[4096] __attribute__((aligned(256)));
static volatile DWORD*v43_shared;
static void v43_init(void){HANDLE h;DWORD i;h=CreateFileMappingA(INVALID_HANDLE_VALUE,0,PAGE_READWRITE,0,16384,"NT4V43Data");if(!h){Nt4V43[2]=0x43b0bad1;return;}v43_shared=(volatile DWORD*)MapViewOfFileEx(h,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!v43_shared){Nt4V43[2]=0x43b0bad2;return;}for(i=0;i<4096;i++)v43_shared[i]=0;v43_shared[0]=0x43a0d00d;}
static void v43_phase(DWORD phase){if(v43_shared)v43_shared[1]=phase;}
static BOOL v43_run(void){STARTUPINFOA si;PROCESS_INFORMATION pi;char path[MAX_PATH];DWORD i,code=0,wait;
 if(!v43_shared)return FALSE;for(i=0;i<sizeof(si);i++)((BYTE*)&si)[i]=0;si.cb=sizeof(si);si.lpDesktop="winsta0\\default";si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_HIDE;
 GetSystemDirectoryA(path,MAX_PATH);lstrcatA(path,"\\U43LAB.EXE");if(!CreateProcessA(path,0,0,0,FALSE,0,0,0,&si,&pi)){v43_shared[3]=GetLastError();return FALSE;}
 wait=WaitForSingleObject(pi.hProcess,240000);if(wait==WAIT_TIMEOUT)TerminateProcess(pi.hProcess,0x43b0dead);GetExitCodeProcess(pi.hProcess,&code);CloseHandle(pi.hThread);CloseHandle(pi.hProcess);
 v43_shared[4]=wait;v43_shared[5]=code;for(i=0;i<4096;i++)Nt4V43[i]=v43_shared[i];if(wait!=WAIT_OBJECT_0||code!=0||v43_shared[2]!=0x43b0d00d){SetLastError(wait==WAIT_TIMEOUT?ERROR_TIMEOUT:ERROR_INVALID_DATA);return FALSE;}return TRUE;
}
