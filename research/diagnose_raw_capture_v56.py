from v56_common import *
p=ROOT/'qualify_raw_capture_v56.py';s=p.read_text()
s=s.replace('UC_MODE_32\n','UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_INVALID,UcError\n')
needle="u.reg_write(U.UC_X86_REG_EFLAGS,0x202);u.emu_start(symbols['_raw56'],stop,count=200)"
replacement="""u.reg_write(U.UC_X86_REG_EFLAGS,0x202);trace=[];invalid=[]
        def ch(uc,address,size,user):trace.append(dict(PC=address,ESP=uc.reg_read(U.UC_X86_REG_ESP),bytes=bytes(uc.mem_read(address,size)).hex()))
        def ih(uc,access,address,size,value,user):invalid.append(dict(access=access,address=address,size=size));return False
        h1=u.hook_add(UC_HOOK_CODE,ch);h2=u.hook_add(UC_HOOK_MEM_INVALID,ih)
        try:u.emu_start(symbols['_raw56'],stop,count=200)
        except UcError as error:
            emit('sync-profile/raw-capture-first-diagnosis.json',dict(kind=kind,error=str(error),trace=trace,invalid=invalid,symbols={k:symbols[k]for k in need},
                saved_sp=struct.unpack('<I',bytes(u.mem_read(symbols['_SavedSp'],4)))[0],
                captured=list(struct.unpack('<9I',bytes(u.mem_read(symbols['_Out'],36)))),first_qualifier_sha256=sha(ROOT/'qualify_raw_capture_v56.py')))
            print('Capture fixture diagnostic:',kind,invalid,'last instructions',trace[-8:]);return
        finally:u.hook_del(h1);u.hook_del(h2)"""
assert needle in s;s=s.replace(needle,replacement).replace('raw-capture-byte-qualification.json','raw-capture-diagnostic-qualified.json')
put(ROOT/'diagnose_raw_capture_generated_v56.py',s.encode())
