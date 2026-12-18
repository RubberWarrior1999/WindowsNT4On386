#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0400
#include <windows.h>
#include <lm.h>
static volatile DWORD*S;
static char setup_path[MAX_PATH],desk_path[MAX_PATH];
static DWORD journal[256];
static void paths44(void){GetWindowsDirectoryA(setup_path,MAX_PATH);lstrcatA(setup_path,"\\TEMP");CreateDirectoryA(setup_path,0);lstrcpyA(desk_path,setup_path);lstrcatA(setup_path,"\\V44SETUP.OK");lstrcatA(desk_path,"\\V44DESK.BIN");}
static BOOL save44(const char*path,DWORD*words){HANDLE f;DWORD n;BOOL ok;f=CreateFileA(path,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(f==INVALID_HANDLE_VALUE)return FALSE;ok=WriteFile(f,words,1024,&n,0)&&n==1024&&FlushFileBuffers(f);CloseHandle(f);return ok;}
static BOOL load44(const char*path,DWORD*words){HANDLE f;DWORD n;BOOL ok;f=CreateFileA(path,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,0,OPEN_EXISTING,0,0);if(f==INVALID_HANDLE_VALUE)return FALSE;ok=ReadFile(f,words,1024,&n,0);CloseHandle(f);return ok&&n==1024;}
static BOOL token44(DWORD*out){
 typedef BOOL(WINAPI*open_t)(HANDLE,DWORD,PHANDLE);typedef BOOL(WINAPI*get_t)(HANDLE,TOKEN_INFORMATION_CLASS,LPVOID,DWORD,PDWORD);
 HMODULE a;open_t open;get_t get;HANDLE token;BYTE data[1024];DWORD n;TOKEN_STATISTICS st;SID*sid;
 a=LoadLibraryA("ADVAPI32.DLL");if(!a)return FALSE;open=(open_t)GetProcAddress(a,"OpenProcessToken");get=(get_t)GetProcAddress(a,"GetTokenInformation");if(!open||!get||!open(GetCurrentProcess(),TOKEN_QUERY,&token))return FALSE;
 if(!get(token,TokenUser,data,sizeof(data),&n)){CloseHandle(token);return FALSE;}sid=(SID*)((TOKEN_USER*)data)->User.Sid;
 out[0]=sid->SubAuthorityCount;for(n=0;n<sid->SubAuthorityCount&&n<8;n++)out[1+n]=sid->SubAuthority[n];
 if(!get(token,TokenStatistics,&st,sizeof(st),&n)){CloseHandle(token);return FALSE;}out[12]=st.AuthenticationId.LowPart;out[13]=st.AuthenticationId.HighPart;out[14]=st.TokenType;CloseHandle(token);return TRUE;
}
static DWORD setup44(void){
 typedef DWORD(WINAPI*add_t)(LPCWSTR,DWORD,LPBYTE,LPDWORD);typedef LONG(WINAPI*create_t)(HKEY,LPCSTR,DWORD,LPSTR,DWORD,REGSAM,LPSECURITY_ATTRIBUTES,PHKEY,LPDWORD);typedef LONG(WINAPI*set_t)(HKEY,LPCSTR,DWORD,DWORD,const BYTE*,DWORD);typedef LONG(WINAPI*close_t)(HKEY);
 HMODULE n,a;add_t add;create_t create;set_t set;close_t close;USER_INFO_1 user;DWORD i,error=0,status,disp,len;HKEY key;char account[64],agent[MAX_PATH];
 n=LoadLibraryA("NETAPI32.DLL");a=LoadLibraryA("ADVAPI32.DLL");if(!n||!a)return 0x44008001;add=(add_t)GetProcAddress(n,"NetUserAdd");create=(create_t)GetProcAddress(a,"RegCreateKeyExA");set=(set_t)GetProcAddress(a,"RegSetValueExA");close=(close_t)GetProcAddress(a,"RegCloseKey");if(!add||!create||!set||!close)return 0x44008002;
 for(i=0;i<sizeof(user);i++)((BYTE*)&user)[i]=0;user.usri1_name=L"V44Lab";user.usri1_password=L"Nt4V44-Lab9!";user.usri1_priv=USER_PRIV_USER;user.usri1_flags=UF_SCRIPT|UF_NORMAL_ACCOUNT|UF_DONT_EXPIRE_PASSWD;
 status=add(0,1,(LPBYTE)&user,&error);S[82]=status;S[83]=error;if(status)return status;
 if(create(HKEY_LOCAL_MACHINE,"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",0,0,0,KEY_SET_VALUE,0,&key,&disp))return 0x44008003;
 len=sizeof(account);if(!GetComputerNameA(account,&len)){close(key);return 0x44008004;}
 if(set(key,"DefaultUserName",0,REG_SZ,(BYTE*)"V44Lab",7)||set(key,"DefaultPassword",0,REG_SZ,(BYTE*)"Nt4V44-Lab9!",12)||set(key,"DefaultDomainName",0,REG_SZ,(BYTE*)account,lstrlenA(account)+1)||set(key,"AutoAdminLogon",0,REG_SZ,(BYTE*)"1",2)){close(key);return 0x44008005;}close(key);
 GetSystemDirectoryA(agent,MAX_PATH);lstrcatA(agent,"\\DESK44.EXE");if(create(HKEY_LOCAL_MACHINE,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",0,0,0,KEY_SET_VALUE,0,&key,&disp))return 0x44008006;
 status=set(key,"V44DesktopProbe",0,REG_SZ,(BYTE*)agent,lstrlenA(agent)+1);close(key);if(status)return status;
 if(create(HKEY_LOCAL_MACHINE,"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",0,0,0,KEY_SET_VALUE,0,&key,&disp))return 0x44008008;
 {char init[MAX_PATH+64];lstrcpyA(init,"userinit,nddeagnt.exe,");lstrcatA(init,agent);status=set(key,"Userinit",0,REG_SZ,(BYTE*)init,lstrlenA(init)+1);}close(key);if(status)return status;
 journal[0]=0x44a0d00d;return save44(setup_path,journal)?0:0x44008007;
}
static LONG shutdown44(void){
 typedef BOOL(WINAPI*open_t)(HANDLE,DWORD,PHANDLE);typedef BOOL(WINAPI*lookup_t)(LPCSTR,LPCSTR,PLUID);typedef BOOL(WINAPI*adjust_t)(HANDLE,BOOL,PTOKEN_PRIVILEGES,DWORD,PTOKEN_PRIVILEGES,PDWORD);typedef LONG(WINAPI*shutdown_t)(DWORD);
 HMODULE a,n;HANDLE token;TOKEN_PRIVILEGES p;open_t open;lookup_t lookup;adjust_t adjust;shutdown_t shut;DWORD err;
 a=LoadLibraryA("ADVAPI32.DLL");n=GetModuleHandleA("NTDLL.DLL");if(!a||!n)return 0x44008101;open=(open_t)GetProcAddress(a,"OpenProcessToken");lookup=(lookup_t)GetProcAddress(a,"LookupPrivilegeValueA");adjust=(adjust_t)GetProcAddress(a,"AdjustTokenPrivileges");shut=(shutdown_t)GetProcAddress(n,"NtShutdownSystem");
 if(!open||!lookup||!adjust||!shut||!open(GetCurrentProcess(),TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY,&token))return 0x44008102;
 p.PrivilegeCount=1;p.Privileges[0].Attributes=SE_PRIVILEGE_ENABLED;if(!lookup(0,"SeShutdownPrivilege",&p.Privileges[0].Luid)){CloseHandle(token);return 0x44008103;}SetLastError(0);if(!adjust(token,FALSE,&p,0,0,0)){CloseHandle(token);return 0x44008104;}err=GetLastError();CloseHandle(token);if(err)return err;
 S[80]=0x44d50001;S[1]=850;{typedef BOOL(WINAPI*shutdown_gui_t)(LPSTR,LPSTR,DWORD,BOOL,BOOL);shutdown_gui_t request=(shutdown_gui_t)GetProcAddress(a,"InitiateSystemShutdownA");if(!request)return 0x45008105;S[90]=0x45005001;S[91]=request(0,0,0,FALSE,FALSE);S[92]=S[91]?0:GetLastError();return S[91]?0:S[92];}
}
#ifndef DESKTOP44
static void watcher44(BOOL first){DWORD start,i,nonce;start=GetTickCount();nonce=S[88];S[84]=first;
 while(GetTickCount()-start<(first?60000:4200000)){
  if(load44(desk_path,journal)&&journal[0]==0x44de5001&&journal[5]==nonce){for(i=0;i<256;i++)S[128+i]=journal[i];S[85]++;if(journal[1]==0x44de5ddd)break;}Sleep(1000);
 }
 S[86]=GetTickCount()-start;S[81]=shutdown44();S[80]=S[81]==0?0x44d50002:0x44d5bad0;Sleep(30000);
}
static BOOL iswatch44(void){char*p=GetCommandLineA();while(*p){if(p[0]=='-'&&p[1]=='-'&&p[2]=='w'&&p[3]=='a'&&p[4]=='t'&&p[5]=='c'&&p[6]=='h')return TRUE;p++;}return FALSE;}
void WINAPI entry(void){HANDLE mapping;STARTUPINFOA si;PROCESS_INFORMATION pi;DWORD i,status;BOOL first;char cmd[MAX_PATH+32];FILETIME time;
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);paths44();mapping=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!mapping)ExitProcess(0x44008010);S=(volatile DWORD*)MapViewOfFileEx(mapping,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x44008011);
 if(iswatch44()){watcher44(S[87]!=0);ExitProcess(0);}
 first=GetFileAttributesA(setup_path)==INVALID_FILE_ATTRIBUTES;S[1]=800;if(first){status=setup44();if(status){S[3]=status;S[2]=0x43b0bad0;ExitProcess(status);}}
 GetSystemTimeAsFileTime(&time);journal[0]=0x44a0d00d;journal[5]=time.dwLowDateTime^time.dwHighDateTime^GetCurrentProcessId();if(!journal[5])journal[5]=1;S[88]=journal[5];if(!save44(setup_path,journal))ExitProcess(0x44008013);
 S[87]=first;for(i=0;i<sizeof(si);i++)((BYTE*)&si)[i]=0;si.cb=sizeof(si);si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_HIDE;GetModuleFileNameA(0,cmd,MAX_PATH);lstrcatA(cmd," --watch");
 if(!CreateProcessA(0,cmd,0,0,FALSE,0,0,0,&si,&pi)){S[3]=GetLastError();S[2]=0x43b0bad0;ExitProcess(0x44008012);}CloseHandle(pi.hThread);CloseHandle(pi.hProcess);S[2]=0x43b0d00d;S[1]=810;ExitProcess(0);
}
#else
static LRESULT CALLBACK window44(HWND h,UINT msg,WPARAM w,LPARAM l){if(msg==WM_PAINT){PAINTSTRUCT ps;HDC dc=BeginPaint(h,&ps);RECT r;GetClientRect(h,&r);FillRect(dc,&r,(HBRUSH)GetStockObject(WHITE_BRUSH));TextOutA(dc,8,8,"NT4 v44 standard-user desktop test",33);Rectangle(dc,8,32,220,90);EndPaint(h,&ps);journal[40]++;return 0;}return DefWindowProcA(h,msg,w,l);}
static BOOL files44(DWORD n){char path[]="E:\\V44DATA.TST";static BYTE data[4096],back[4096];HANDLE f;DWORD i,got,crc=2166136261U;for(i=0;i<4096;i++)data[i]=(BYTE)(i+n);f=CreateFileA(path,GENERIC_READ|GENERIC_WRITE,0,0,CREATE_ALWAYS,0,0);if(f==INVALID_HANDLE_VALUE){journal[41]=GetLastError();return FALSE;}
 if(!WriteFile(f,data,4096,&got,0)||got!=4096||!FlushFileBuffers(f)||SetFilePointer(f,0,0,FILE_BEGIN)==INVALID_SET_FILE_POINTER||!ReadFile(f,back,4096,&got,0)||got!=4096){CloseHandle(f);return FALSE;}
 CloseHandle(f);for(i=0;i<4096;i++){if(data[i]!=back[i])return FALSE;crc=(crc^back[i])*16777619U;}journal[42]=crc;journal[43]++;return TRUE;
}
static BOOL vb44(const char*name,DWORD slot){typedef WCHAR*(WINAPI*conv_t)(LONG);typedef void(WINAPI*free_t)(WCHAR*);HMODULE v,o;conv_t conv;free_t release;DWORD i;WCHAR*s;v=LoadLibraryA(name);o=LoadLibraryA("OLEAUT32.DLL");if(!v||!o)return FALSE;conv=(conv_t)GetProcAddress(v,"__vbaStrI4");release=(free_t)GetProcAddress(o,"SysFreeString");if(!conv||!release)return FALSE;for(i=0;i<256;i++){s=conv((LONG)i-128);if(!s)return FALSE;release(s);journal[slot]++;}return TRUE;}
void WINAPI entry(void){DWORD start,now,n=0,length=64,i;char user[64];HWND h;WNDCLASSA wc;MSG m;MEMORYSTATUS mem;HANDLE singleton;static DWORD incoming[256];
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);paths44();if(!load44(setup_path,journal))ExitProcess(0x44008201);{DWORD nonce=journal[5];for(i=0;i<256;i++)journal[i]=0;journal[5]=nonce;}journal[0]=0x44de5001;journal[2]=GetCurrentProcessId();
 singleton=CreateMutexA(0,TRUE,"V44DesktopProbeSingleton");if(!singleton||GetLastError()==ERROR_ALREADY_EXISTS)ExitProcess(0x44008202);
 {typedef BOOL(WINAPI*user_t)(LPSTR,LPDWORD);HMODULE a=LoadLibraryA("ADVAPI32.DLL");user_t get=(user_t)GetProcAddress(a,"GetUserNameA");journal[3]=get&&get(user,&length)&&lstrcmpiA(user,"V44Lab")==0;}
 journal[4]=token44(journal+8);journal[24]=(DWORD)GetProcessWindowStation();journal[25]=(DWORD)GetThreadDesktop(GetCurrentThreadId());
 for(i=0;i<sizeof(wc);i++)((BYTE*)&wc)[i]=0;wc.lpfnWndProc=window44;wc.hInstance=GetModuleHandleA(0);wc.lpszClassName="V44STANDARD";wc.hCursor=LoadCursorA(0,IDC_ARROW);RegisterClassA(&wc);h=CreateWindowExA(0,"V44STANDARD","NT4 v44",WS_OVERLAPPEDWINDOW,20,20,300,180,0,0,wc.hInstance,0);journal[26]=(DWORD)h;if(!h){journal[1]=0x44de5bad;save44(desk_path,journal);ExitProcess(1);}ShowWindow(h,SW_SHOW);UpdateWindow(h);
 journal[27]=vb44("MSVBVM50.DLL",44);journal[28]=vb44("MSVBVM60.DLL",45);start=GetTickCount();journal[30]=start;
 do{while(PeekMessageA(&m,0,0,0,PM_REMOVE)){TranslateMessage(&m);DispatchMessageA(&m);}now=GetTickCount();if((n++%10)==0){if(load44(setup_path,incoming)&&incoming[5]!=journal[5]){journal[5]=incoming[5];start=now;journal[30]=start;journal[49]++;}if(!files44(n))journal[46]++;InvalidateRect(h,0,FALSE);mem.dwLength=sizeof(mem);GlobalMemoryStatus(&mem);journal[47]=mem.dwAvailPhys;journal[48]=mem.dwAvailPageFile;journal[31]=now-start;journal[60]=journal[31]>=900000;journal[61]=journal[31]>=1800000;journal[62]=journal[31]>=3600000;save44(desk_path,journal);}Sleep(100);}while(now-start<3600000);
 journal[31]=GetTickCount()-start;journal[60]=journal[31]>=900000;journal[61]=journal[31]>=1800000;journal[62]=journal[31]>=3600000;journal[1]=0x44de5ddd;save44(desk_path,journal);DestroyWindow(h);ExitProcess(0);
}
#endif
