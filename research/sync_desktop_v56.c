#include <windows.h>
static DWORD J[1024];static volatile DWORD*S;static CRITICAL_SECTION C;
static HANDLE Ready;static volatile LONG Value;static volatile DWORD Paints,Timers;
static void begin56(DWORD phase){S[20]=0x49aab001;S[21]=phase;S[23]=GetCurrentThreadId();S[22]=1;S[1]=5550+phase;}
static void end56(void){S[22]=0;Sleep(10);}
static BOOL persist56(void){DWORD n=0;HANDLE h=CreateFileA("C:\\V56SYNC.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(h==INVALID_HANDLE_VALUE)return FALSE;BOOL ok=WriteFile(h,J,sizeof(J),&n,0)&&n==sizeof(J);ok=FlushFileBuffers(h)&&ok;CloseHandle(h);return ok;}
static DWORD WINAPI waiter56(void*x){SetEvent(Ready);EnterCriticalSection(&C);Value++;LeaveCriticalSection(&C);return 0;}
static DWORD WINAPI stress56(void*x){DWORD i;for(i=0;i<64;i++){EnterCriticalSection(&C);Value++;LeaveCriticalSection(&C);}return 0;}
static LRESULT CALLBACK window56(HWND w,UINT m,WPARAM a,LPARAM b){
 if(m==WM_PAINT){PAINTSTRUCT ps;RECT r;HDC dc=BeginPaint(w,&ps);if(dc){GetClientRect(w,&r);FillRect(dc,&r,(HBRUSH)GetStockObject(LTGRAY_BRUSH));TextOutA(dc,8,8,"NT4 v56 synchronization",23);EndPaint(w,&ps);Paints++;}return 0;}
 if(m==WM_TIMER){Timers++;return 0;}return DefWindowProcA(w,m,a,b);
}
void WINAPI entry(void){
 HANDLE map=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!map)ExitProcess(0x560010);
 S=MapViewOfFileEx(map,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x560011);
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);J[0]=0x56ca5a7a;J[2]=0x56cad001;J[3]=GetCurrentThreadId();J[4]=sizeof(C);
 if(sizeof(C)!=24){J[1]++;goto finish;}if(!persist56()){J[1]++;goto finish;}
 begin56(20);J[10]=GetTickCount();
 for(DWORD i=0;i<16;i++){
  DWORD slot=32+i*8;J[slot]=i;InitializeCriticalSection(&C);Value=0;
  Ready=CreateEventA(0,TRUE,FALSE,0);if(!Ready){J[1]++;DeleteCriticalSection(&C);break;}
  EnterCriticalSection(&C);EnterCriticalSection(&C);LeaveCriticalSection(&C);Value++;
  HANDLE t=CreateThread(0,0,waiter56,0,0,0);
  if(!t){J[1]++;LeaveCriticalSection(&C);CloseHandle(Ready);DeleteCriticalSection(&C);break;}
  J[slot+1]=WaitForSingleObject(Ready,2000);
  DWORD start=GetTickCount();while(((volatile LONG*)&C)[1]==0&&(DWORD)(GetTickCount()-start)<1000)Sleep(1);
  J[slot+2]=(DWORD)((volatile LONG*)&C)[1];if(!J[slot+2])J[1]++;
  LeaveCriticalSection(&C);J[slot+3]=WaitForSingleObject(t,5000);DWORD code=0xffffffff;
  if(!GetExitCodeThread(t,&code))J[1]++;J[slot+4]=code;J[slot+5]=(DWORD)Value;
  if(J[slot+1]!=WAIT_OBJECT_0||J[slot+3]!=WAIT_OBJECT_0||code||Value!=2)J[1]++;
  if(J[slot+3]!=WAIT_OBJECT_0){J[slot+7]=0xbad00001;CloseHandle(t);CloseHandle(Ready);end56();goto finish;}
  CloseHandle(t);CloseHandle(Ready);DeleteCriticalSection(&C);J[slot+6]=1;J[5]++;if(!persist56()){J[1]++;break;}
 }
 J[11]=GetTickCount();end56();
 begin56(21);J[12]=GetTickCount();InitializeCriticalSection(&C);Value=0;HANDLE workers[4];DWORD made=0;
 for(DWORD k=0;k<4;k++){workers[k]=CreateThread(0,0,stress56,0,0,0);if(!workers[k]){J[1]++;break;}made++;}
 BOOL allDone=TRUE;for(DWORD k=0;k<made;k++){DWORD wr=WaitForSingleObject(workers[k],5000),code=0xffffffff;GetExitCodeThread(workers[k],&code);J[180+k*2]=wr;J[181+k*2]=code;if(wr!=WAIT_OBJECT_0||code){J[1]++;allDone=FALSE;}CloseHandle(workers[k]);}
 J[6]=(DWORD)Value;if(Value!=(LONG)(made*64))J[1]++;
 if(!allDone){end56();goto finish;}DeleteCriticalSection(&C);J[13]=GetTickCount();end56();
 begin56(22);J[14]=GetTickCount();static WNDCLASSA wc;
 wc.lpfnWndProc=window56;wc.hInstance=GetModuleHandleA(0);wc.lpszClassName="NT4V56Sync";J[7]=RegisterClassA(&wc);
 HWND win=CreateWindowExA(0,"NT4V56Sync","NT4 v56 desktop profile",WS_OVERLAPPEDWINDOW,40,40,300,180,0,0,wc.hInstance,0);
 if(!win){J[1]++;end56();goto finish;}ShowWindow(win,SW_SHOW);UpdateWindow(win);J[8]=(DWORD)SetTimer(win,1,50,0);
 for(DWORD k=0;k<64;k++){MSG msg;InvalidateRect(win,0,FALSE);UpdateWindow(win);while(PeekMessageA(&msg,0,0,0,PM_REMOVE)){TranslateMessage(&msg);DispatchMessageA(&msg);}Sleep(10);}
 J[16]=Paints;J[17]=Timers;if(!Paints||!Timers||!J[8])J[1]++;KillTimer(win,1);DestroyWindow(win);UnregisterClassA("NT4V56Sync",wc.hInstance);J[15]=GetTickCount();end56();
 finish:J[2]=0x56cad00d;if(!persist56())J[1]++;begin56(99);end56();S[10]=1;S[11]=J[1];S[2]=J[1]?0x43b0bad0:0x43b0d00d;S[1]=5585;Sleep(5000);ExitProcess(J[1]);
}
