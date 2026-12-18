#include <windows.h>
static DWORD J[2048];static volatile DWORD*S;static BYTE Pattern[4096],Readback[4096];
static void begin57(DWORD phase){S[20]=0x49aab001;S[21]=phase;S[23]=GetCurrentThreadId();S[22]=1;S[1]=5550+phase;}
static void end57(void){S[22]=0;Sleep(20);}
static BOOL persist57(void){DWORD n=0;HANDLE h=CreateFileA("C:\\V57CTX.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(h==INVALID_HANDLE_VALUE)return FALSE;BOOL ok=WriteFile(h,J,sizeof(J),&n,0)&&n==sizeof(J);ok=FlushFileBuffers(h)&&ok;CloseHandle(h);return ok;}
static void file57(char drive,DWORD phase,DWORD at){
 char path[]="C:\\V57CX01.TMP";path[0]=drive;HANDLE h=INVALID_HANDLE_VALUE;BOOL owned=FALSE;
 for(DWORD k=1;k<=9;k++){path[9]=(char)('0'+k);h=CreateFileA(path,GENERIC_READ|GENERIC_WRITE,0,0,CREATE_NEW,FILE_ATTRIBUTE_TEMPORARY|FILE_FLAG_WRITE_THROUGH,0);if(h!=INVALID_HANDLE_VALUE){owned=TRUE;break;}if(GetLastError()!=ERROR_FILE_EXISTS)break;}
 J[at]=(DWORD)drive;J[at+1]=(DWORD)owned;if(!owned){J[at+2]=GetLastError();J[1]|=2;return;}
 begin57(phase);J[at+3]=GetTickCount();
 for(DWORD n=0;n<32;n++){
  DWORD slot=128+(phase-40)*320+n*8,w=0,r=0;for(DWORD i=0;i<4096;i++)Pattern[i]=(BYTE)((i*37+n*19+drive)&255);
  J[slot]=n;J[slot+1]=SetFilePointer(h,0,0,FILE_BEGIN);J[slot+2]=(DWORD)WriteFile(h,Pattern,sizeof(Pattern),&w,0);J[slot+3]=w;J[slot+4]=(DWORD)FlushFileBuffers(h);
  DWORD seek=SetFilePointer(h,0,0,FILE_BEGIN);J[slot+5]=(DWORD)ReadFile(h,Readback,sizeof(Readback),&r,0);J[slot+6]=r;
  DWORD mismatches=0;for(DWORD i=0;i<4096;i++)if(Pattern[i]!=Readback[i])mismatches++;J[slot+7]=mismatches;
  if(J[slot+1]!=0||seek!=0||!J[slot+2]||w!=4096||!J[slot+4]||!J[slot+5]||r!=4096||mismatches)J[1]|=4;J[at+4]++;
 }
 J[at+5]=GetTickCount();end57();J[at+6]=(DWORD)CloseHandle(h);if(owned)J[at+7]=(DWORD)DeleteFileA(path);if(!J[at+6]||!J[at+7])J[1]|=8;
}
void WINAPI entry(void){
 HANDLE mapping=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!mapping)ExitProcess(0x57e10010);
 S=MapViewOfFileEx(mapping,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x57e10011);
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);J[0]=0x57e15a7a;J[2]=0x57e1d001;J[3]=GetCurrentThreadId();if(!persist57()){J[1]|=1;goto finish;}
 file57('C',40,16);if(!persist57())J[1]|=1;
 {DWORD drives=GetLogicalDrives();J[4]=drives;char root[]="D:\\",fs[32];char found=0;
  for(DWORD d=3;d<26;d++)if(drives&(1UL<<d)){root[0]=(char)('A'+d);DWORD type=GetDriveTypeA(root);if(type!=DRIVE_FIXED)continue;fs[0]=0;DWORD serial=0,max=0,flags=0;
   if(GetVolumeInformationA(root,0,0,&serial,&max,&flags,fs,sizeof(fs))&&fs[0]=='N'&&fs[1]=='T'&&fs[2]=='F'&&fs[3]=='S'&&!fs[4]){found=root[0];break;}}
  J[5]=(DWORD)found;if(found)file57(found,41,32);else J[6]=1;
 }if(!persist57())J[1]|=1;
 begin57(42);J[48]=GetTickCount();
 for(DWORD n=0;n<16;n++){DWORD size=4096*(1+n%8),slot=800+n*8;BYTE*p=VirtualAlloc(0,size,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);J[slot]=n;J[slot+1]=size;J[slot+2]=(DWORD)p;
  if(!p){J[slot+3]=GetLastError();J[1]|=16;continue;}DWORD checksum=0;for(DWORD i=0;i<size;i++){p[i]=(BYTE)((i+n)&255);checksum+=p[i];}
  J[slot+4]=checksum;J[slot+5]=(DWORD)VirtualFree(p,0,MEM_RELEASE);if(checksum!=size/256*32640||!J[slot+5])J[1]|=32;J[49]++;
 }J[50]=GetTickCount();end57();
 finish:J[2]=0x57e1d00d;if(!persist57())J[1]|=1;begin57(99);end57();S[10]=1;S[11]=J[1];S[2]=J[1]?0x43b0bad0:0x43b0d00d;S[1]=5585;Sleep(5000);ExitProcess(J[1]);
}
