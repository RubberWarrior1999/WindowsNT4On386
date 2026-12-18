#include <windows.h>
void* memset(void*p,int c,size_t n){volatile BYTE*q=p;while(n--)*q++=(BYTE)c;return p;}
typedef struct OBJ{void**v;}OBJ;
typedef HRESULT(WINAPI*QI)(OBJ*,const GUID*,void**);
typedef ULONG(WINAPI*REFOP)(OBJ*);
typedef HRESULT(WINAPI*PARSE)(OBJ*,HWND,void*,WCHAR*,ULONG*,void**,ULONG*);
typedef HRESULT(WINAPI*BIND)(OBJ*,void*,void*,const GUID*,void**);
typedef HRESULT(WINAPI*ENUMERATE)(OBJ*,HWND,DWORD,OBJ**);
static const GUID unknown_iid={0,0,0,{0xc0,0,0,0,0,0,0,0x46}};
static const GUID folder_iid={0x000214e6,0,0,{0xc0,0,0,0,0,0,0,0x46}};
static DWORD J[32768],records,errors,seen_ptr[256],seen_gen[256],seen_count;static volatile DWORD*S;static OBJ*shared;static volatile LONG worker_errors;static LONG(WINAPI*increment)(volatile LONG*);
static void note(DWORD kind,DWORD a,DWORD b,DWORD c,DWORD d,DWORD e,DWORD f,DWORD g){DWORD at=64+records*16;if(at+16>=32768){errors++;return;}J[at]=kind;J[at+1]=a;J[at+2]=b;J[at+3]=c;J[at+4]=d;J[at+5]=e;J[at+6]=f;J[at+7]=g;records++;S[10]=records;}
static DWORD generation(OBJ*p){DWORD i;for(i=0;i<seen_count;i++)if(seen_ptr[i]==(DWORD)p)return ++seen_gen[i];if(seen_count>=256){errors++;return 0;}seen_ptr[seen_count]=(DWORD)p;seen_gen[seen_count++]=1;return 1;}
static DWORD WINAPI worker(void*x){DWORD n;(void)x;REFOP add=(void*)shared->v[1],release=(void*)shared->v[2];for(n=0;n<128;n++){ULONG r=add(shared);if(r<2||r>9)increment(&worker_errors);release(shared);}release(shared);return 0;}
void WINAPI entry(void){HANDLE map=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!map)ExitProcess(0x51020001);S=(volatile DWORD*)MapViewOfFileEx(map,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x51020002);SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);S[1]=5200;J[0]=0x5102da7a;
 HMODULE shell=LoadLibraryA("SHELL32.DLL");HRESULT(WINAPI*getdesktop)(OBJ**)=(void*)GetProcAddress(shell,"SHGetDesktopFolder");HRESULT(WINAPI*getmalloc)(OBJ**)=(void*)GetProcAddress(shell,"SHGetMalloc");increment=(void*)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"),"InterlockedIncrement");OBJ*desktop=0,*allocator=0;HRESULT hr=getdesktop?getdesktop(&desktop):E_FAIL;HRESULT mh=getmalloc?getmalloc(&allocator):E_FAIL;J[4]=(DWORD)shell;J[5]=(DWORD)desktop;J[6]=(DWORD)allocator;note(1,hr,mh,(DWORD)desktop,(DWORD)allocator,0,0,0);if(FAILED(hr)||FAILED(mh)||!desktop||!allocator){errors++;goto done;}
 WCHAR*paths[3]={L"C:\\WINNT",L"C:\\WINNT\\SYSTEM32",L"C:\\"};DWORD iteration,path;
 for(iteration=0;iteration<24;iteration++)for(path=0;path<3;path++){void*pidl=0;OBJ*folder=0,*identity=0,*enumerator=0;ULONG eaten=0,attrs=0;WCHAR text[64];DWORD n=0;while((text[n]=paths[path][n])!=0)n++;
  hr=((PARSE)desktop->v[3])(desktop,0,0,text,&eaten,&pidl,&attrs);note(2,iteration,path,hr,(DWORD)pidl,eaten,attrs,0);if(FAILED(hr)||!pidl){errors++;continue;}
  hr=((BIND)desktop->v[5])(desktop,pidl,0,&folder_iid,(void**)&folder);((void(WINAPI*)(OBJ*,void*))allocator->v[5])(allocator,pidl);if(FAILED(hr)||!folder){note(3,iteration,path,hr,(DWORD)folder,0,0,0);errors++;continue;}
  DWORD gen=generation(folder),before=((DWORD*)folder)[3];REFOP add=(void*)folder->v[1],release=(void*)folder->v[2];DWORD bound=(DWORD)add==(DWORD)shell+0x28fc&&(DWORD)release==(DWORD)shell+0x1f4e;note(3,iteration,path,hr,(DWORD)folder,gen,before,bound);if(!bound||before<1||before>1024){errors++;release(folder);continue;}
  ULONG added=add(folder);hr=((QI)folder->v[0])(folder,&unknown_iid,(void**)&identity);DWORD after=((DWORD*)folder)[3];note(4,(DWORD)folder,gen,before,added,hr,(DWORD)identity,after);if(added!=before+1||FAILED(hr)||identity!=folder||after!=before+2)errors++;
  if(identity)((REFOP)identity->v[2])(identity);release(folder);if(((DWORD*)folder)[3]!=before)errors++;
  if(iteration%8==0){hr=((ENUMERATE)folder->v[4])(folder,0,0x60,&enumerator);note(5,(DWORD)folder,gen,hr,(DWORD)enumerator,0,0,0);if(enumerator)((REFOP)enumerator->v[2])(enumerator);}
  if(iteration==0&&path==0&&before==1){DWORD i;HANDLE threads[4];shared=folder;worker_errors=0;for(i=0;i<4;i++)add(folder);for(i=0;i<4;i++)threads[i]=CreateThread(0,0,worker,0,0,0);DWORD wait=WaitForMultipleObjects(4,threads,TRUE,120000);for(i=0;i<4;i++)if(threads[i])CloseHandle(threads[i]);note(6,(DWORD)folder,gen,wait,worker_errors,((DWORD*)folder)[3],4,128);if(wait>=4||worker_errors||((DWORD*)folder)[3]!=1)errors++;}
  ULONG final=release(folder);note(7,(DWORD)folder,gen,before,final,final==0,0,0);/* No memory access after the final Release. */
 }
 ((REFOP)desktop->v[2])(desktop);((REFOP)allocator->v[2])(allocator);
 done:J[1]=records;J[2]=errors;J[3]=0x5102d00d;J[7]=seen_count;J[8]=GetCurrentProcessId();J[9]=GetCurrentThreadId();DWORD written=0;HANDLE file=CreateFileA("C:\\V51LIFE.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);BOOL ok=file!=INVALID_HANDLE_VALUE&&WriteFile(file,J,sizeof(J),&written,0)&&written==sizeof(J)&&FlushFileBuffers(file);if(file!=INVALID_HANDLE_VALUE)CloseHandle(file);S[11]=ok?errors:0x51020003;S[2]=ok&&!errors?0x43b0d00d:0x43b0bad0;S[1]=5290;Sleep(5000);ExitProcess(S[11]);}
