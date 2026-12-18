#include <windows.h>
static DWORD J[1024];static volatile DWORD*S;static volatile DWORD P[2][32];
static void begin56(DWORD phase){S[20]=0x49aab001;S[21]=phase;S[23]=GetCurrentThreadId();S[22]=1;S[1]=5550+phase;}
static void end56(void){S[22]=0;Sleep(10);}
static BOOL persist56(void){DWORD n=0;HANDLE h=CreateFileA("C:\\V56PNT.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(h==INVALID_HANDLE_VALUE)return FALSE;BOOL ok=WriteFile(h,J,sizeof(J),&n,0)&&n==sizeof(J);ok=FlushFileBuffers(h)&&ok;CloseHandle(h);return ok;}
static LRESULT paint56(DWORD k,HWND w,UINT m,WPARAM a,LPARAM b){
 if(m==WM_PAINT){PAINTSTRUCT ps;RECT r,clip;r.left=r.top=r.right=r.bottom=0;clip=r;P[k][0]++;SetLastError(0);HDC dc=BeginPaint(w,&ps);P[k][1]=(DWORD)dc;P[k][2]=GetLastError();
  if(dc){P[k][3]++;P[k][4]=(DWORD)GetClientRect(w,&r);P[k][5]=(DWORD)r.right;P[k][6]=(DWORD)r.bottom;
   P[k][7]=(DWORD)GetClipBox(dc,&clip);P[k][8]=(DWORD)clip.right;P[k][9]=(DWORD)clip.bottom;
   P[k][10]=(DWORD)FillRect(dc,&r,(HBRUSH)GetStockObject(LTGRAY_BRUSH));P[k][11]=(DWORD)TextOutA(dc,8,8,"NT4 paint diagnostic",20);
   P[k][12]=(DWORD)GetPixel(dc,1,1);P[k][13]=(DWORD)EndPaint(w,&ps);
  }else P[k][14]++;return 0;}
 if(m==WM_TIMER){P[k][15]++;return 0;}if(m==WM_ERASEBKGND)P[k][16]++;if(m==WM_SHOWWINDOW)P[k][17]++;if(m==WM_SIZE)P[k][18]++;
 return DefWindowProcA(w,m,a,b);
}
static LRESULT CALLBACK procA(HWND w,UINT m,WPARAM a,LPARAM b){return paint56(0,w,m,a,b);}
static LRESULT CALLBACK procB(HWND w,UINT m,WPARAM a,LPARAM b){return paint56(1,w,m,a,b);}
void WINAPI entry(void){
 HANDLE map=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!map)ExitProcess(0x56b010);
 S=MapViewOfFileEx(map,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x56b011);
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);J[0]=0x56b05a7a;J[2]=0x56b0d001;J[3]=GetCurrentThreadId();if(!persist56()){J[1]++;goto finish;}
 for(DWORD k=0;k<2;k++){
  static WNDCLASSA wc;wc.lpfnWndProc=k?procB:procA;wc.hInstance=GetModuleHandleA(0);wc.lpszClassName=k?"NT4V56PaintB":"NT4V56PaintA";
  if(k){wc.style=CS_HREDRAW|CS_VREDRAW;wc.hbrBackground=(HBRUSH)GetStockObject(LTGRAY_BRUSH);}
  DWORD h=16+k*24;begin56(25+k);J[h]=GetTickCount();J[h+1]=RegisterClassA(&wc);
  SetLastError(0);HWND win=CreateWindowExA(0,wc.lpszClassName,"NT4 v56 paint diagnosis",WS_OVERLAPPEDWINDOW,40,40,300,180,0,0,wc.hInstance,0);J[h+2]=(DWORD)win;J[h+3]=GetLastError();
  if(!win){J[1]++;end56();continue;}J[h+4]=(DWORD)ShowWindow(win,SW_SHOW);J[h+5]=(DWORD)IsWindowVisible(win);J[h+6]=(DWORD)SetTimer(win,1,50,0);
  for(DWORD n=0;n<16;n++){
   DWORD at=128+k*256+n*8;RECT r;MSG msg;J[at]=(DWORD)GetUpdateRect(win,&r,FALSE);J[at+1]=(DWORD)InvalidateRect(win,0,FALSE);SetLastError(0);J[at+2]=(DWORD)UpdateWindow(win);J[at+3]=GetLastError();
   while(PeekMessageA(&msg,0,0,0,PM_REMOVE)){TranslateMessage(&msg);DispatchMessageA(&msg);}J[at+4]=P[k][0];J[at+5]=P[k][3];J[at+6]=P[k][15];Sleep(10);
  }
  J[h+7]=P[k][0];J[h+8]=P[k][3];J[h+9]=P[k][14];
  InvalidateRect(win,0,FALSE);J[h+10]=(DWORD)SendMessageA(win,WM_PAINT,0,0);J[h+11]=P[k][0];J[h+12]=P[k][3];
  SetLastError(0);HDC own=GetDC(win);J[h+13]=(DWORD)own;J[h+14]=GetLastError();if(own){J[h+15]=(DWORD)GetPixel(own,1,1);J[h+16]=(DWORD)ReleaseDC(win,own);}
  J[h+17]=(DWORD)KillTimer(win,1);J[h+18]=(DWORD)DestroyWindow(win);J[h+19]=(DWORD)UnregisterClassA(wc.lpszClassName,wc.hInstance);J[h+20]=GetTickCount();
  for(DWORD q=0;q<32;q++)J[768+k*32+q]=P[k][q];J[4]++;end56();
 }
 finish:J[2]=0x56b0d00d;if(!persist56())J[1]++;begin56(99);end56();S[10]=1;S[11]=J[1];S[2]=J[1]?0x43b0bad0:0x43b0d00d;S[1]=5585;Sleep(5000);ExitProcess(J[1]);
}
