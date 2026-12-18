#define P34_ORIGINAL_RVA 0x36000
#define P34_COMPACT_RVA 0x36100
#define P34_FUSED_RVA 0x36200
#define P34_MAX_FUNCTION_BYTES 247
/* Included only in the directed diagnostic DLL. No CRT or visible windows. */
typedef BOOL (WINAPI *P34POLY)(HDC,const POLYTEXTW*,int);
#define P34_PARAM_CASES 30
typedef struct {
    DWORD marker,index,n,length,font,height,position,clip,array,repetitions,api_calls,api_success;
    DWORD warm_calls[3],calls[3],success[3],pixel_hash[3],pixels_equal;
    DWORD ticks[4][3][2],actual_height;
    WCHAR actual_face[32];
} P34CASE;
__declspec(dllexport) volatile P34CASE Nt4PolyCases[P34_PARAM_CASES];
__declspec(dllexport) DWORD Nt4PolyCount=P34_PARAM_CASES,Nt4PolyStride=sizeof(P34CASE);
__declspec(dllexport) DWORD Nt4PolyFrequency[2];
static DWORD p34_hash(const DWORD *p) {DWORD h=0,i;for(i=0;i<256*128;i++)h=h*33+p[i];return h;}
static BOOL p34_error(DWORD n) {Nt4PerfState[18]=n;return FALSE;}
static BOOL poly_directed(void) {
    P34POLY functions[3];DWORD i,j,k,b,v,rep;HDC dc;HBITMAP bitmap;HGDIOBJ oldbitmap;BITMAPINFO info;DWORD *bits;LARGE_INTEGER a,z,freq;MEMORY_BASIC_INFORMATION mbi;
    HMODULE module=GetModuleHandleA("GDI32.DLL");TEXTMETRICW metrics;WCHAR text[129];
    const DWORD nvalues[6]={0,1,2,8,16,32},lengths[5]={0,1,16,64,128},heights[3]={8,12,24};
    const DWORD schedule[4][3]={{0,1,2},{2,1,0},{1,0,2},{2,0,1}};
    const WCHAR *faces[3]={L"System",L"Courier New",L"Arial"};
    const DWORD entries[3]={P34_ORIGINAL_RVA,P34_COMPACT_RVA,P34_FUSED_RVA};
    if(!module)return p34_error(1);
    for(v=0;v<3;v++) {
        functions[v]=(P34POLY)((BYTE*)module+entries[v]);
        if(!VirtualQuery((void*)functions[v],&mbi,sizeof(mbi))||mbi.State!=MEM_COMMIT||(mbi.Protect&255)!=PAGE_EXECUTE_READ)return p34_error(2);
        if(!VirtualLock((void*)functions[v],P34_MAX_FUNCTION_BYTES))return p34_error(3);
        if(*(BYTE*)functions[v]!=0x55 || *((BYTE*)functions[v]+1)!=0x8b)return p34_error(4);
    }
    if(!VirtualLock((BYTE*)module+0x16d05,247))return p34_error(5);
    Nt4PerfState[19]=1;
    for(i=0;i<sizeof(info);i++)((BYTE*)&info)[i]=0;
    info.bmiHeader.biSize=40;info.bmiHeader.biWidth=256;info.bmiHeader.biHeight=-128;info.bmiHeader.biPlanes=1;info.bmiHeader.biBitCount=32;info.bmiHeader.biCompression=BI_RGB;
    dc=CreateCompatibleDC(0);if(!dc)return p34_error(6);bitmap=CreateDIBSection(dc,&info,DIB_RGB_COLORS,(void**)&bits,0,0);if(!bitmap)return p34_error(7);oldbitmap=SelectObject(dc,bitmap);SetBkMode(dc,TRANSPARENT);
    for(j=0;j<128;j++)text[j]=(WCHAR)('A'+j%26);text[128]=0;
    if(!QueryPerformanceFrequency(&freq))return p34_error(8);Nt4PolyFrequency[0]=freq.LowPart;Nt4PolyFrequency[1]=freq.HighPart;
    Nt4PerfState[1]=6;
    for(i=0;i<P34_PARAM_CASES;i++) {
        volatile P34CASE *c=&Nt4PolyCases[i];POLYTEXTW *array;HFONT font;HGDIOBJ oldfont;HRGN clip=0;DWORD pixels[3];int x,y;
        c->index=i;c->n=nvalues[i%6];c->length=lengths[(i/6)%5];c->font=(i/3+i/11)%3;c->height=heights[(i/2+i/7)%3];c->position=(i/5)%3;c->clip=(i/7)%3;
        c->repetitions=c->n*c->length>256?4:c->n*c->length>32?16:128;
        array=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,(c->n?c->n:1)*sizeof(POLYTEXTW));if(!array)return p34_error(9);c->array=(DWORD)array;
        x=c->position==0?-24:c->position==1?0:12;y=c->position==0?-8:c->position==1?0:8;
        for(j=0;j<c->n;j++){array[j].x=x+(j%4)*2;array[j].y=y+(j%8)*8;array[j].n=c->length;array[j].lpstr=text;array[j].uiFlags=0;array[j].pdx=0;SetRect(&array[j].rcl,0,0,256,128);}
        font=CreateFontW(-(int)c->height,0,0,0,FW_NORMAL,0,0,0,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,DEFAULT_QUALITY,DEFAULT_PITCH,faces[c->font]);if(!font)return p34_error(10);oldfont=SelectObject(dc,font);
        if(GetTextMetricsW(dc,&metrics))c->actual_height=metrics.tmHeight;GetTextFaceW(dc,32,(WCHAR*)c->actual_face);
        if(c->clip==1)clip=CreateRectRgn(0,0,40,24);else if(c->clip==2)clip=CreateRectRgn(0,0,0,0);
        SelectClipRgn(dc,0);PatBlt(dc,0,0,256,128,WHITENESS);if(clip)SelectClipRgn(dc,clip);
        for(j=0;j<2;j++){c->api_calls++;if(PolyTextOutW(dc,array,c->n))c->api_success++;}
        for(v=0;v<3;v++) {
            SelectClipRgn(dc,0);PatBlt(dc,0,0,256,128,WHITENESS);if(clip)SelectClipRgn(dc,clip);
            for(j=0;j<2;j++){c->warm_calls[v]++;if(functions[v](dc,array,c->n))c->success[v]++;}
            pixels[v]=p34_hash(bits);c->pixel_hash[v]=pixels[v];
        }
        c->pixels_equal=pixels[0]==pixels[1]&&pixels[0]==pixels[2];if(!c->pixels_equal)return p34_error(11);
        for(b=0;b<4;b++)for(k=0;k<3;k++) {
            v=schedule[b][k];SelectClipRgn(dc,0);PatBlt(dc,0,0,256,128,WHITENESS);if(clip)SelectClipRgn(dc,clip);
            QueryPerformanceCounter(&a);
            for(rep=0;rep<c->repetitions;rep++){c->calls[v]++;if(functions[v](dc,array,c->n))c->success[v]++;}
            QueryPerformanceCounter(&z);c->ticks[b][v][0]=z.LowPart-a.LowPart;c->ticks[b][v][1]=z.HighPart-a.HighPart-(z.LowPart<a.LowPart);
        }
        SelectClipRgn(dc,0);if(clip)DeleteObject(clip);SelectObject(dc,oldfont);DeleteObject(font);c->marker=0x34f0d00d;Nt4PerfState[24]=i+1;
        /* Arrays remain allocated: each case has a unique lifetime cookie. */
    }
    SelectObject(dc,oldbitmap);DeleteObject(bitmap);DeleteDC(dc);Nt4PerfState[1]=7;
    for(i=0;i<2000000;i++)Nt4PerfState[16]++; /* >4M native dispatches publish all completed cases. */
    return TRUE;
}
