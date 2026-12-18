#include <windows.h>
static DWORD J[2048];
static volatile DWORD *S;
static volatile DWORD C[16];
static STARTUPINFOA Startup;
static WNDCLASSA WC;

static void phase57(DWORD n){S[20]=0x49aab001;S[21]=n;S[23]=GetCurrentThreadId();S[22]=1;S[1]=5550+n;}
static void end57(void){S[22]=0;Sleep(10);}
static BOOL save57(void){DWORD n=0;HANDLE h=CreateFileA("C:\\V57PNT4.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(h==INVALID_HANDLE_VALUE)return FALSE;BOOL ok=WriteFile(h,J,sizeof(J),&n,0)&&n==sizeof(J);ok=FlushFileBuffers(h)&&ok;CloseHandle(h);return ok;}
static LRESULT CALLBACK proc57(HWND w,UINT m,WPARAM a,LPARAM b){
 if(m==WM_PAINT){PAINTSTRUCT ps;RECT r;r.left=r.top=r.right=r.bottom=0;C[0]++;SetLastError(0);HDC dc=BeginPaint(w,&ps);C[3]=(DWORD)dc;C[4]=GetLastError();
  if(dc){C[1]++;GetClientRect(w,&r);C[9]=(DWORD)r.right;C[10]=(DWORD)r.bottom;RECT clip;clip=r;C[8]=(DWORD)GetClipBox(dc,&clip);
   C[5]=(DWORD)FillRect(dc,&r,(HBRUSH)GetStockObject(LTGRAY_BRUSH));C[6]=(DWORD)TextOutA(dc,8,8,"NT4 startup paint",17);C[11]=(DWORD)GetPixel(dc,1,1);C[7]=(DWORD)EndPaint(w,&ps);
  }else C[2]++;return 0;}
 if(m==WM_TIMER){C[12]++;return 0;}if(m==WM_SHOWWINDOW)C[13]++;if(m==WM_SIZE)C[14]++;if(m==WM_ERASEBKGND)C[15]++;
 return DefWindowProcA(w,m,a,b);
}
static void loop57(HWND w,DWORD stage){
 for(DWORD k=0;k<64;k++){RECT r;MSG msg;DWORD at=128+stage*512+k*8;r.left=r.top=r.right=r.bottom=0;
  J[at]=(DWORD)GetUpdateRect(w,&r,FALSE);J[at+1]=(DWORD)InvalidateRect(w,0,FALSE);SetLastError(0);J[at+2]=(DWORD)UpdateWindow(w);J[at+3]=GetLastError();
  while(PeekMessageA(&msg,0,0,0,PM_REMOVE)){TranslateMessage(&msg);DispatchMessageA(&msg);}
  J[at+4]=(DWORD)IsWindowVisible(w);J[at+5]=C[0];J[at+6]=C[1];J[at+7]=C[12];Sleep(10);
 }
}
void WINAPI entry(void){
 HANDLE map=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!map)ExitProcess(0x57a10010);
 S=MapViewOfFileEx(map,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x57a10011);
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);J[0]=0x57a15a7a;J[2]=0x57a1d001;J[3]=GetCurrentThreadId();J[4]=sizeof(WC);J[5]=sizeof(Startup);
 GetStartupInfoA(&Startup);J[6]=Startup.dwFlags;J[7]=Startup.wShowWindow;J[8]=Startup.cb;if(!save57()){J[1]|=1;goto finish;}
 WC.lpfnWndProc=proc57;WC.hInstance=GetModuleHandleA(0);WC.lpszClassName="NT4V57Startup";
 J[10]=RegisterClassA(&WC);if(!J[10]){J[1]|=2;goto finish;}
 SetLastError(0);HWND win=CreateWindowExA(0,WC.lpszClassName,"NT4 v57 startup control",WS_OVERLAPPEDWINDOW,40,40,300,180,0,0,WC.hInstance,0);J[11]=(DWORD)win;J[12]=GetLastError();
 if(!win){J[1]|=4;UnregisterClassA(WC.lpszClassName,WC.hInstance);goto finish;}J[13]=(DWORD)IsWindowVisible(win);
 phase57(30);J[40]=GetTickCount();J[14]=(DWORD)ShowWindow(win,SW_SHOW);J[15]=(DWORD)IsWindowVisible(win);J[16]=(DWORD)SetTimer(win,1,50,0);if(!J[16])J[1]|=8;
 loop57(win,0);J[20]=C[1];J[21]=C[2];J[22]=C[0];J[23]=C[12];J[41]=GetTickCount();for(DWORD q=0;q<16;q++)J[1360+q]=C[q];end57();save57();
 phase57(31);J[42]=GetTickCount();J[17]=(DWORD)ShowWindow(win,SW_SHOW);J[18]=(DWORD)IsWindowVisible(win);loop57(win,1);
 J[24]=C[1];J[25]=C[2];J[26]=C[0];J[27]=C[12];J[43]=GetTickCount();for(DWORD q=0;q<16;q++)J[1400+q]=C[q];end57();
 if(J[24]<=J[20])J[1]|=0x10;if(J[27]<=J[23])J[1]|=0x20;
 J[28]=(DWORD)KillTimer(win,1);J[29]=(DWORD)DestroyWindow(win);J[30]=(DWORD)UnregisterClassA(WC.lpszClassName,WC.hInstance);if(!J[28]||!J[29]||!J[30])J[1]|=0x40;
 finish:J[2]=0x57a1d00d;if(!save57())J[1]|=1;phase57(99);end57();S[10]=1;S[11]=J[1];S[2]=J[1]?0x43b0bad0:0x43b0d00d;S[1]=5585;Sleep(5000);ExitProcess(J[1]);
}
