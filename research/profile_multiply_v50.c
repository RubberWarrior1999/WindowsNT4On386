#define COBJMACROS
#define DIRECTDRAW_VERSION 0x0300
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <ddraw.h>
void*memset(void*p,int c,size_t n){volatile BYTE*q=p;while(n--)*q++=(BYTE)c;return p;}
static volatile DWORD *S;static DWORD R[4096],used,issues;static COLORREF colors[16];static DWORD dialog_ticks;
static void note(DWORD kind,DWORD a,DWORD b,DWORD c,DWORD d){DWORD at=32+used*5;if(at+5>=4096){issues++;return;}R[at]=kind;R[at+1]=a;R[at+2]=b;R[at+3]=c;R[at+4]=d;used++;S[10]=used;}
static LRESULT CALLBACK proc(HWND w,UINT m,WPARAM a,LPARAM b){return DefWindowProcA(w,m,a,b);}
static UINT_PTR CALLBACK color_hook(HWND w,UINT m,WPARAM a,LPARAM b){(void)a;(void)b;if(m==WM_INITDIALOG){dialog_ticks=0;SetTimer(w,1,100,0);}if(m==WM_TIMER){RECT r;DWORD i;GetClientRect(w,&r);for(i=0;i<8;i++){int x=20+(i*37)%(r.right>40?r.right-20:20),y=20+(i*29)%(r.bottom>40?r.bottom-20:20);SendMessageA(w,WM_LBUTTONDOWN,MK_LBUTTON,MAKELPARAM(x,y));SendMessageA(w,WM_MOUSEMOVE,MK_LBUTTON,MAKELPARAM(x+1,y+1));SendMessageA(w,WM_LBUTTONUP,0,MAKELPARAM(x+1,y+1));}RedrawWindow(w,0,0,RDW_INVALIDATE|RDW_UPDATENOW|RDW_ALLCHILDREN);if(++dialog_ticks>=3){KillTimer(w,1);PostMessageA(w,WM_COMMAND,IDCANCEL,0);}}return 0;}
static void text_controls(HWND parent){HWND status,list,tip,edit;HDC dc=GetDC(parent);RECT r={0,0,280,28};DWORD i;LVCOLUMNA col;LVITEMA item;TOOLINFOA tool;
 InitCommonControls();status=CreateWindowExA(0,STATUSCLASSNAMEA,"alpha beta gamma",WS_CHILD|WS_VISIBLE,0,0,280,24,parent,0,GetModuleHandleA(0),0);
 list=CreateWindowExA(0,WC_LISTVIEWA,"",WS_CHILD|WS_VISIBLE|LVS_REPORT,0,30,290,100,parent,0,GetModuleHandleA(0),0);
 ZeroMemory(&col,sizeof(col));col.mask=LVCF_TEXT|LVCF_WIDTH;col.pszText="NT4 v49";col.cx=120;SendMessageA(list,LVM_INSERTCOLUMNA,0,(LPARAM)&col);
 ZeroMemory(&item,sizeof(item));item.mask=LVIF_TEXT;item.pszText="wide & short\ttext";SendMessageA(list,LVM_INSERTITEMA,0,(LPARAM)&item);
 tip=CreateWindowExA(0,TOOLTIPS_CLASSA,"",WS_POPUP|TTS_ALWAYSTIP,0,0,0,0,parent,0,GetModuleHandleA(0),0);ZeroMemory(&tool,sizeof(tool));tool.cbSize=sizeof(tool);tool.uFlags=TTF_IDISHWND|TTF_SUBCLASS;tool.hwnd=parent;tool.uId=(UINT_PTR)list;tool.lpszText="alpha beta\r\ngamma && delta";SendMessageA(tip,TTM_ADDTOOLA,0,(LPARAM)&tool);
 edit=CreateWindowExW(0,L"EDIT",L"alpha beta\r\ngamma delta\r\none two three",WS_CHILD|WS_VISIBLE|ES_MULTILINE|WS_VSCROLL,0,140,270,60,parent,0,GetModuleHandleA(0),0);
 for(i=0;i<24;i++){char buffer[64];int w=40+(i*11)%240;SetRect(&r,0,0,w,28+(i%3)*12);SetBkColor(dc,RGB(i,40,80));DrawStatusTextA(dc,&r,i&1?"left\tcenter\tright":"&alpha beta gamma delta",i%4?0:SBT_POPOUT);SendMessageA(status,SB_SETTEXTA,0,(LPARAM)(i&1?"small":"longer & marked text"));SendMessageA(list,LVM_SETCOLUMNWIDTH,0,w);SendMessageW(edit,EM_SETSEL,i%16,(i%16)+5);SendMessageW(edit,EM_SCROLLCARET,0,0);RedrawWindow(parent,0,0,RDW_INVALIDATE|RDW_UPDATENOW|RDW_ALLCHILDREN);GetWindowTextA(status,buffer,sizeof(buffer));note(1,i,w,status!=0,list!=0);}

 tool.cbSize=40;tool.uFlags=TTF_IDISHWND|TTF_TRACK|TTF_ABSOLUTE;SendMessageA(tip,TTM_DELTOOLA,0,(LPARAM)&tool);SendMessageA(tip,TTM_ADDTOOLA,0,(LPARAM)&tool);
 for(i=0;i<8;i++){tool.lpszText=i&1?"aaaaaaaaaaaa bbbbbbbbbbbbb ccccccccccccc ddddddddddd":"one two three four five six seven eight nine ten";SendMessageA(tip,TTM_UPDATETIPTEXTA,0,(LPARAM)&tool);SendMessageA(tip,TTM_SETMAXTIPWIDTH,0,16+i*19);SendMessageA(tip,TTM_TRACKPOSITION,0,MAKELPARAM(20+i*7,20+i*3));SendMessageA(tip,TTM_TRACKACTIVATE,TRUE,(LPARAM)&tool);RedrawWindow(tip,0,0,RDW_INVALIDATE|RDW_UPDATENOW|RDW_ALLCHILDREN);Sleep(25);SendMessageA(tip,TTM_TRACKACTIVATE,FALSE,(LPARAM)&tool);}

 DestroyWindow(edit);DestroyWindow(tip);DestroyWindow(list);DestroyWindow(status);ReleaseDC(parent,dc);
}
static void polytext(HWND w){HDC dc=GetDC(w);DWORD n,i;POLYTEXTW p[32];SIZE size;WCHAR text[]=L"NT4 v49 text";for(n=1;n<=16;n++){for(i=0;i<n;i++){p[i].x=(i%4)*60;p[i].y=(i/4)*16;p[i].n=12;p[i].lpstr=text;p[i].uiFlags=0;SetRect(&p[i].rcl,0,0,300,200);p[i].pdx=0;}BOOL ok=PolyTextOutW(dc,p,n);GetTextExtentPoint32W(dc,text,12,&size);note(2,n,ok,size.cx,size.cy);if(!ok)issues++;}ReleaseDC(w,dc);}
static void color_dialog(HWND w){DWORD i;for(i=0;i<3;i++){CHOOSECOLORA cc;ZeroMemory(&cc,sizeof(cc));cc.lStructSize=sizeof(cc);cc.hwndOwner=w;cc.rgbResult=RGB(i*60,90,160);cc.lpCustColors=colors;cc.Flags=CC_RGBINIT|CC_FULLOPEN|CC_ENABLEHOOK;cc.lpfnHook=color_hook;BOOL result=ChooseColorA(&cc);DWORD err=CommDlgExtendedError();note(3,i,result,err,dialog_ticks);if(err||dialog_ticks<1)issues++;}}
static void ddraw(HWND w){HMODULE lib=LoadLibraryA("DDRAW.DLL");typedef HRESULT(WINAPI*CREATE)(GUID*,LPDIRECTDRAW*,IUnknown*);CREATE create=lib?(CREATE)GetProcAddress(lib,"DirectDrawCreate"):0;LPDIRECTDRAW dd=0;HRESULT hr=create?create((GUID*)2,&dd,0):E_FAIL;DWORD n;note(4,0,hr,0,0);if(FAILED(hr))return;hr=IDirectDraw_SetCooperativeLevel(dd,w,DDSCL_NORMAL);note(4,1,hr,0,0);
 for(n=0;n<4;n++){DDSURFACEDESC desc,locked;LPDIRECTDRAWSURFACE src=0,dst=0;DWORD width=16+n*13,height=8+n*3,x,y;RECT sr,dr;ZeroMemory(&desc,sizeof(desc));desc.dwSize=sizeof(desc);desc.dwFlags=DDSD_CAPS|DDSD_WIDTH|DDSD_HEIGHT|DDSD_PIXELFORMAT;desc.dwWidth=width;desc.dwHeight=height;desc.ddsCaps.dwCaps=DDSCAPS_OFFSCREENPLAIN|DDSCAPS_SYSTEMMEMORY;desc.ddpfPixelFormat.dwSize=sizeof(desc.ddpfPixelFormat);desc.ddpfPixelFormat.dwFlags=DDPF_RGB;desc.ddpfPixelFormat.dwRGBBitCount=24;desc.ddpfPixelFormat.dwRBitMask=0xff0000;desc.ddpfPixelFormat.dwGBitMask=0xff00;desc.ddpfPixelFormat.dwBBitMask=0xff;
  hr=IDirectDraw_CreateSurface(dd,&desc,&src,0);note(4,2,hr,width,height);if(FAILED(hr))continue;hr=IDirectDraw_CreateSurface(dd,&desc,&dst,0);if(FAILED(hr)){IDirectDrawSurface_Release(src);continue;}ZeroMemory(&locked,sizeof(locked));locked.dwSize=sizeof(locked);hr=IDirectDrawSurface_Lock(src,0,&locked,DDLOCK_WAIT,0);
  if(SUCCEEDED(hr)){for(y=0;y<height;y++)for(x=0;x<width*3;x++)((BYTE*)locked.lpSurface)[y*locked.lPitch+x]=(BYTE)(x+y+n);IDirectDrawSurface_Unlock(src,locked.lpSurface);}
  SetRect(&sr,1,1,width-1,height-1);SetRect(&dr,0,0,width-2,height-2);hr=IDirectDrawSurface_Blt(dst,&dr,src,&sr,DDBLT_WAIT,0);note(4,3,hr,width,height);
  if(SUCCEEDED(hr)){DWORD bad=0;ZeroMemory(&locked,sizeof(locked));locked.dwSize=sizeof(locked);HRESULT rh=IDirectDrawSurface_Lock(dst,0,&locked,DDLOCK_WAIT,0);if(SUCCEEDED(rh)){for(y=0;y<height-2;y++)for(x=0;x<(width-2)*3;x++)if(((BYTE*)locked.lpSurface)[y*locked.lPitch+x]!=(BYTE)(x+3+y+1+n))bad++;IDirectDrawSurface_Unlock(dst,locked.lpSurface);}note(4,4,rh,bad,0);if(bad)issues++;}IDirectDrawSurface_Release(dst);IDirectDrawSurface_Release(src);
 }IDirectDraw_Release(dd);FreeLibrary(lib);
}
static const BYTE C50code0_0[]={0x8b,0xc7,0x6b,0xc0,0x28,0x8b,0xd6,0x03,0xc6,0x3b,0xf0};
static const BYTE C50code0_1[]={0x8d,0x04,0xbf,0x8b,0xd6,0x8d,0x44,0xc6,0x00,0x3b,0xf0};
static const BYTE C50code1_0[]={0x8b,0xc6,0x69,0xc0,0xff,0xff,0xff,0x7f,0x03,0xc1,0x8d,0x44,0x00,0x04};
static const BYTE C50code1_1[]={0x8d,0x46,0x00,0xc1,0xe0,0x1f,0x29,0xf0,0x03,0xc1,0x8d,0x44,0x00,0x04};
static const BYTE C50code2_0[]={0x6b,0xc0,0x03,0x03,0xf2};
static const BYTE C50code2_1[]={0x8d,0x04,0x40,0x03,0xf2};
static const BYTE C50code3_0[]={0x66,0x6b,0xc9,0x05,0x8d,0x04,0x55,0x00,0x00,0x00,0x00,0x2b,0xf8,0x3b,0xfb};
static const BYTE C50code3_1[]={0x66,0x8d,0x0c,0x89,0x8d,0x04,0x55,0x00,0x00,0x00,0x00,0x2b,0xf8,0x3b,0xfb};
static DWORD C50in[8] __attribute__((used)),C50out[9] __attribute__((used)),C50saved __attribute__((used)),C50fn __attribute__((used));
static DWORD C50journal[8192];
static __attribute__((naked,noinline)) void C50capture(void){__asm__ volatile(
"pushfl;pushal;movl %esp,_C50saved;movl _C50in,%eax;movl _C50in+4,%ecx;movl _C50in+8,%edx;movl _C50in+12,%ebx;movl _C50in+20,%ebp;movl _C50in+24,%esi;movl _C50in+28,%edi;pushl $0x246;popfl;call *_C50fn;"
"movl %eax,_C50out;movl %ecx,_C50out+4;movl %edx,_C50out+8;movl %ebx,_C50out+12;movl %esp,_C50out+16;movl %ebp,_C50out+20;movl %esi,_C50out+24;movl %edi,_C50out+28;pushfl;popl _C50out+32;movl _C50saved,%esp;popal;popfl;ret;");}
static DWORD C50multiply(void){
 const BYTE* codes[4][2]={{C50code0_0,C50code0_1},{C50code1_0,C50code1_1},{C50code2_0,C50code2_1},{C50code3_0,C50code3_1}};
 DWORD sizes[4]={sizeof(C50code0_0),sizeof(C50code1_0),sizeof(C50code2_0),sizeof(C50code3_0)};
 DWORD seeds[12]={0,1,2,7,15,0x7fff,0xffff,0x7fffffff,0x80000000,0xffffffff,0x13579bdf,0x2468ace0};
 BYTE* code=VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);if(!code||!VirtualLock(code,4096))return 1;
 DWORD n,c,a,i,count=0,bad=0,baseline[9];C50journal[0]=0x5003da7a;C50journal[4]=4;C50journal[5]=12;C50fn=(DWORD)code;
 for(c=0;c<4;c++)for(n=0;n<12;n++)for(a=0;a<2;a++){
  for(i=0;i<sizes[c];i++)code[i]=codes[c][a][i];code[sizes[c]]=0xc3;if(!FlushInstructionCache(GetCurrentProcess(),code,sizes[c]+1))bad++;
  C50in[0]=seeds[n];C50in[1]=(seeds[n]&0xffff)|0xa5a50000;C50in[2]=seeds[n]+0x2468ace0;C50in[3]=0x89abcdef;C50in[5]=0x5a5a5a5a;C50in[6]=seeds[n];C50in[7]=seeds[n];C50capture();
  DWORD p=64+count*16;C50journal[p]=c;C50journal[p+1]=n;C50journal[p+2]=a;C50journal[p+3]=seeds[n];C50journal[p+4]=C50saved;for(i=0;i<9;i++)C50journal[p+5+i]=C50out[i];C50journal[p+14]=C50fn;C50journal[p+15]=sizes[c];
  if(!a)for(i=0;i<9;i++)baseline[i]=C50out[i];else for(i=0;i<9;i++)if(baseline[i]!=C50out[i])bad++;
  if(C50out[4]!=C50saved)bad++;count++;
 }
 VirtualUnlock(code,4096);VirtualFree(code,0,MEM_RELEASE);C50journal[1]=count;C50journal[2]=bad;C50journal[3]=0x5003d00d;
 HANDLE f=CreateFileA("C:\\V50MUL.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);DWORD written=0;BOOL ok=f!=INVALID_HANDLE_VALUE&&WriteFile(f,C50journal,sizeof(C50journal),&written,0)&&written==sizeof(C50journal)&&FlushFileBuffers(f);if(f!=INVALID_HANDLE_VALUE)CloseHandle(f);return bad+!ok;
}

void WINAPI entry(void){HANDLE map=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!map)ExitProcess(0x49020001);S=(volatile DWORD*)MapViewOfFileEx(map,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x49020002);WNDCLASSA wc;ZeroMemory(&wc,sizeof(wc));wc.lpfnWndProc=proc;wc.hInstance=GetModuleHandleA(0);wc.lpszClassName="NT4v49Private";RegisterClassA(&wc);HWND w=CreateWindowExA(0,wc.lpszClassName,"NT4 v49 private workload",WS_OVERLAPPEDWINDOW|WS_VISIBLE,0,0,340,240,0,0,wc.hInstance,0);SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);R[0]=0x4902da7a;S[1]=1400;text_controls(w);S[1]=1401;polytext(w);S[1]=1402;color_dialog(w);S[1]=1403;ddraw(w);issues+=C50multiply();DestroyWindow(w);R[1]=used;R[2]=issues;R[3]=0x4902d00d;DWORD written;HANDLE f=CreateFileA("C:\\V49WORK.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(f==INVALID_HANDLE_VALUE||!WriteFile(f,R,sizeof(R),&written,0)||written!=sizeof(R)||!FlushFileBuffers(f))issues++;if(f!=INVALID_HANDLE_VALUE)CloseHandle(f);S[11]=issues;S[2]=issues?0x43b0bad0:0x43b0d00d;S[1]=1490;Sleep(5000);ExitProcess(issues?1:0);}
