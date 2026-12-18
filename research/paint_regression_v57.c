#include <windows.h>
static DWORD J[2048];static volatile DWORD*S;
static volatile DWORD Paints,Timers;
static void phase57(DWORD n){S[20]=0x49aab001;S[21]=n;S[23]=GetCurrentThreadId();S[22]=1;S[1]=5550+n;}
static void end57(void){S[22]=0;Sleep(10);}
static BOOL save57(void){DWORD n=0;HANDLE h=CreateFileA("C:\\V57PREG.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(h==INVALID_HANDLE_VALUE)return FALSE;BOOL ok=WriteFile(h,J,sizeof(J),&n,0)&&n==sizeof(J);ok=FlushFileBuffers(h)&&ok;CloseHandle(h);return ok;}
/* Same callback and original paint/timer criterion as the failed v56 bank. */
static LRESULT CALLBACK window57(HWND w,UINT m,WPARAM a,LPARAM b){
 if(m==WM_PAINT){PAINTSTRUCT ps;RECT r;HDC dc=BeginPaint(w,&ps);if(dc){GetClientRect(w,&r);FillRect(dc,&r,(HBRUSH)GetStockObject(LTGRAY_BRUSH));TextOutA(dc,8,8,"NT4 v56 synchronization",23);EndPaint(w,&ps);Paints++;}return 0;}
 if(m==WM_TIMER){Timers++;return 0;}return DefWindowProcA(w,m,a,b);
}
static void dib57(void){
 BITMAPINFO bi;for(DWORD n=0;n<sizeof(bi);n++)((BYTE*)&bi)[n]=0;
 bi.bmiHeader.biSize=sizeof(BITMAPINFOHEADER);bi.bmiHeader.biWidth=8;bi.bmiHeader.biHeight=8;bi.bmiHeader.biPlanes=1;bi.bmiHeader.biBitCount=32;bi.bmiHeader.biCompression=BI_RGB;
 HDC dc=CreateCompatibleDC(0),copy=CreateCompatibleDC(0);void *bits=0,*bits2=0;
 HBITMAP bm=CreateDIBSection(dc,&bi,DIB_RGB_COLORS,&bits,0,0),bm2=CreateDIBSection(copy,&bi,DIB_RGB_COLORS,&bits2,0,0);
 HGDIOBJ prev=0,prev2=0;HBRUSH brush=0;DWORD errors=0;J[300]=(DWORD)dc;J[301]=(DWORD)copy;J[302]=(DWORD)bm;J[303]=(DWORD)bm2;J[304]=(DWORD)bits;J[305]=(DWORD)bits2;
 if(!dc||!copy||!bm||!bm2||!bits||!bits2){errors|=1;goto cleanup;}
 prev=SelectObject(dc,bm);prev2=SelectObject(copy,bm2);J[306]=(DWORD)prev;J[307]=(DWORD)prev2;
 if(!prev||prev==HGDI_ERROR||!prev2||prev2==HGDI_ERROR){errors|=2;goto cleanup;}
 brush=CreateSolidBrush(RGB(0x12,0x34,0x56));if(!brush){errors|=4;goto cleanup;}
 {RECT r;r.left=r.top=0;r.right=r.bottom=8;J[308]=(DWORD)FillRect(dc,&r,brush);J[309]=(DWORD)GdiFlush();
  for(DWORD n=0;n<64;n++)if((((volatile DWORD*)bits)[n]&0xffffff)==0x123456)J[310]++;
  J[311]=(DWORD)SetPixel(dc,3,4,RGB(0xab,0xcd,0xef));J[312]=(DWORD)GdiFlush();J[313]=((volatile DWORD*)bits)[(7-4)*8+3]&0xffffff;
  J[314]=(DWORD)BitBlt(copy,0,0,8,8,dc,0,0,SRCCOPY);J[315]=(DWORD)GdiFlush();
  for(DWORD n=0;n<64;n++){DWORD want=n==27?0xabcdef:0x123456;if((((volatile DWORD*)bits2)[n]&0xffffff)==want)J[316]++;}
  if(!J[308]||!J[309]||J[310]!=64||J[311]!=RGB(0xab,0xcd,0xef)||!J[312]||J[313]!=0xabcdef||!J[314]||!J[315]||J[316]!=64)errors|=8;
 }
 cleanup:
 if(prev&&prev!=HGDI_ERROR)J[320]=(DWORD)SelectObject(dc,prev);if(prev2&&prev2!=HGDI_ERROR)J[321]=(DWORD)SelectObject(copy,prev2);
 if(brush)J[322]=(DWORD)DeleteObject(brush);if(bm)J[323]=(DWORD)DeleteObject(bm);if(bm2)J[324]=(DWORD)DeleteObject(bm2);
 if(dc)J[325]=(DWORD)DeleteDC(dc);if(copy)J[326]=(DWORD)DeleteDC(copy);
 if(!J[320]||!J[321]||!J[322]||!J[323]||!J[324]||!J[325]||!J[326])errors|=16;
 J[327]=errors;if(errors)J[1]|=0x100;
}
void WINAPI entry(void){
 HANDLE map=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!map)ExitProcess(0x57b10010);
 S=MapViewOfFileEx(map,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x57b10011);
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);J[0]=0x57b15a7a;J[2]=0x57b1d001;J[3]=GetCurrentThreadId();if(!save57()){J[1]|=1;goto finish;}
 for(DWORD cycle=0;cycle<3;cycle++){
  DWORD at=32+cycle*32;static WNDCLASSA wc;Paints=Timers=0;
  wc.lpfnWndProc=window57;wc.hInstance=GetModuleHandleA(0);wc.lpszClassName="NT4V56Sync";J[at]=RegisterClassA(&wc);
  if(!J[at]){J[1]|=2;break;}
  HWND win=CreateWindowExA(0,"NT4V56Sync","NT4 v56 desktop profile",WS_OVERLAPPEDWINDOW,40,40,300,180,0,0,wc.hInstance,0);J[at+1]=(DWORD)win;
  if(!win){J[1]|=4;UnregisterClassA("NT4V56Sync",wc.hInstance);break;}
  phase57(32+cycle);J[at+2]=GetTickCount();ShowWindow(win,SW_SHOW);
  /* Explicit second show consumes the inherited hidden startup state. */
  ShowWindow(win,SW_SHOW);J[at+3]=(DWORD)IsWindowVisible(win);UpdateWindow(win);J[at+4]=(DWORD)SetTimer(win,1,50,0);
  for(DWORD k=0;k<64;k++){MSG msg;InvalidateRect(win,0,FALSE);UpdateWindow(win);while(PeekMessageA(&msg,0,0,0,PM_REMOVE)){TranslateMessage(&msg);DispatchMessageA(&msg);}Sleep(10);}
  J[at+5]=Paints;J[at+6]=Timers;if(!Paints||!Timers||!J[at+4])J[1]|=8;
  J[at+7]=(DWORD)KillTimer(win,1);J[at+8]=(DWORD)DestroyWindow(win);J[at+9]=(DWORD)UnregisterClassA("NT4V56Sync",wc.hInstance);J[at+10]=GetTickCount();
  if(!J[at+3]||!J[at+7]||!J[at+8]||!J[at+9])J[1]|=16;J[4]++;end57();if(!save57())J[1]|=1;
 }
 phase57(35);dib57();end57();
 finish:J[2]=0x57b1d00d;if(!save57())J[1]|=1;phase57(99);end57();S[10]=1;S[11]=J[1];S[2]=J[1]?0x43b0bad0:0x43b0d00d;S[1]=5585;Sleep(5000);ExitProcess(J[1]);
}
