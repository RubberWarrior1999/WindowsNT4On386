#include <windows.h>
static DWORD J[4096];static volatile DWORD*S;static BYTE*Pattern57,*Read57;
static void begin57(DWORD phase){S[20]=0x49aab001;S[21]=phase;S[23]=GetCurrentThreadId();S[22]=1;S[1]=5550+phase;}
static void end57(void){S[22]=0;Sleep(20);}
static BOOL persist57(void){DWORD n=0;HANDLE h=CreateFileA("C:\\V57MDL.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(h==INVALID_HANDLE_VALUE)return FALSE;BOOL ok=WriteFile(h,J,sizeof(J),&n,0)&&n==sizeof(J);ok=FlushFileBuffers(h)&&ok;CloseHandle(h);return ok;}
static void file57(char drive,DWORD phase,DWORD job,DWORD size){
 char path[]="C:\\V57M001.TMP";path[0]=drive;HANDLE h=INVALID_HANDLE_VALUE;BOOL owned=FALSE;DWORD header=16+job*16;
 J[header]=(DWORD)drive;J[header+3]=phase;J[header+4]=size;
 for(DWORD k=1;k<=9;k++){path[9]=(char)('0'+k);h=CreateFileA(path,GENERIC_READ|GENERIC_WRITE,0,0,CREATE_NEW,FILE_ATTRIBUTE_TEMPORARY|FILE_FLAG_WRITE_THROUGH|FILE_FLAG_NO_BUFFERING,0);if(h!=INVALID_HANDLE_VALUE){owned=TRUE;break;}DWORD error=GetLastError();J[header+2]=error;if(error!=ERROR_FILE_EXISTS)break;}
 J[header+1]=(DWORD)owned;if(!owned){J[1]|=2;return;}J[header+2]=0;
 begin57(phase);J[header+8]=GetTickCount();
 for(DWORD n=0;n<16;n++){
  DWORD slot=256+job*256+n*16,w=0,r=0;for(DWORD i=0;i<size;i++)Pattern57[i]=(BYTE)((i*37+n*19+drive+job)&255);
  J[slot]=n;J[slot+1]=SetFilePointer(h,0,0,FILE_BEGIN);J[slot+2]=(DWORD)WriteFile(h,Pattern57,size,&w,0);if(!J[slot+2])J[slot+9]=GetLastError();J[slot+3]=w;
  J[slot+4]=(DWORD)FlushFileBuffers(h);if(!J[slot+4])J[slot+11]=GetLastError();J[slot+5]=SetFilePointer(h,0,0,FILE_BEGIN);
  J[slot+6]=(DWORD)ReadFile(h,Read57,size,&r,0);if(!J[slot+6])J[slot+10]=GetLastError();J[slot+7]=r;
  DWORD mismatches=0;for(DWORD i=0;i<size;i++)if(Pattern57[i]!=Read57[i])mismatches++;J[slot+8]=mismatches;
  if(J[slot+1]||J[slot+5]||!J[slot+2]||w!=size||!J[slot+4]||!J[slot+6]||r!=size||mismatches)J[1]|=4;J[header+5]++;
 }
 J[header+9]=GetTickCount();end57();J[header+6]=(DWORD)CloseHandle(h);if(owned)J[header+7]=(DWORD)DeleteFileA(path);if(!J[header+6]||!J[header+7])J[1]|=8;
}
void WINAPI entry(void){
 HANDLE mapping=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!mapping)ExitProcess(0x57d60010);
 S=MapViewOfFileEx(mapping,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x57d60011);
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);J[0]=0x57d65a7a;J[2]=0x57d6d001;J[3]=GetCurrentThreadId();
 Pattern57=VirtualAlloc(0,131072,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);Read57=VirtualAlloc(0,131072,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);J[7]=(DWORD)Pattern57;J[8]=(DWORD)Read57;
 if(!Pattern57||!Read57){J[1]|=16;goto cleanup;}if(!persist57()){J[1]|=1;goto cleanup;}
 file57('C',46,0,8192);if(!persist57())J[1]|=1;file57('C',47,1,131072);if(!persist57())J[1]|=1;
 {DWORD drives=GetLogicalDrives();J[4]=drives;char root[]="D:\\",fs[32];char found=0;
  for(DWORD d=3;d<26;d++)if(drives&(1UL<<d)){root[0]=(char)('A'+d);if(GetDriveTypeA(root)!=DRIVE_FIXED)continue;fs[0]=0;DWORD serial=0,max=0,flags=0;
   if(GetVolumeInformationA(root,0,0,&serial,&max,&flags,fs,sizeof(fs))&&fs[0]=='N'&&fs[1]=='T'&&fs[2]=='F'&&fs[3]=='S'&&!fs[4]){found=root[0];break;}}
  J[5]=(DWORD)found;if(found){file57(found,48,2,8192);if(!persist57())J[1]|=1;file57(found,49,3,131072);}else J[6]=1;
 }
 cleanup:if(Read57){J[9]=(DWORD)VirtualFree(Read57,0,MEM_RELEASE);if(!J[9])J[1]|=32;}if(Pattern57){J[10]=(DWORD)VirtualFree(Pattern57,0,MEM_RELEASE);if(!J[10])J[1]|=32;}
 J[2]=0x57d6d00d;if(!persist57())J[1]|=1;begin57(99);end57();S[10]=1;S[11]=J[1];S[2]=J[1]?0x43b0bad0:0x43b0d00d;S[1]=5585;Sleep(5000);ExitProcess(J[1]);
}
