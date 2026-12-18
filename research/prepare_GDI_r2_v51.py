from v51_common import *
path=ROOT/'GDI_contract_test_v51.c';text=path.read_text()
anchor='static void alias_tests(void)'
checkpoint='static void checkpoint51(void){J[1]=records;J[2]=errors;DWORD n=0;HANDLE f=CreateFileA("C:\\\\V51GDI.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){WriteFile(f,J,sizeof(J),&n,0);FlushFileBuffers(f);CloseHandle(f);}}\n'
assert text.count(anchor)==1;text=text.replace(anchor,checkpoint+anchor)
old='DWORD returned=fn[arm](actual,text,count),last=GetLastError();'
new='J[3]=0x5103a000+test*2+arm;J[8]=test;J[9]=arm;checkpoint51();DWORD returned=fn[arm](actual,text,count),last=GetLastError();'
assert text.count(old)==1;text=text.replace(old,new)
old='protected_poly51();mode51=0;'
new='J[3]=0x5103b000+test*2+arm;J[8]=test;J[9]=arm;checkpoint51();protected_poly51();mode51=0;'
assert text.count(old)==1;text=text.replace(old,new)
old='debugger_tests();alias_tests();'
new='J[3]=0x51030001;checkpoint51();debugger_tests();J[3]=0x51030002;checkpoint51();alias_tests();'
assert text.count(old)==1;text=text.replace(old,new)
put(ROOT/'GDI_contract_test_v51_r2.c',text.encode())
emit('GDI-functional-checkpoint-recipe.json',dict(parent_source_sha256=sha(path),source_sha256=sha(ROOT/'GDI_contract_test_v51_r2.c'),
    purpose='Retain completed debugger tests and last started PolyTextOutW/fault case if process exits early',
    no_checkpoints_inside_exception_handler=True,no_timing_claim=True,system_GDI_not_replaced=True))
print('GDI r2 partial-journal recipe ready',flush=True)
