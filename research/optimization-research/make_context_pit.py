"""Isolated synthetic XADD plus INC/DEC gate. Fixed EAX kill models a proven dead value only."""
from astra import *
import subprocess
guard('prepare conditional ARM')
source=(D/'bank.py').read_text()
def change(old,new):
    global source
    assert old in source,old
    source=source.replace(old,new)
source=source[:source.index('    disk=REF')] + """    im=pe((REF/'sources/ntoskrnl.exe').read_bytes())
    assert cpu=='am386-dx40'
    db=read(D/'contexts.json')['results']
    choices=[]
    for step in (-1,1):
        row=next(r for r in db if r['delta']==step)
        for mode,b in [('trap',row['old']),('locked',row['candidate'])]:
            # Common setup, exact 5B sequence, neutral EAX overwrite and return.
            choices.append(dict(name=mode+str(step),source='8b4c240c'+b+'89d0c3',trampoline='cc',step=step&0xffffffff,requires_synthetic_UD=mode=='trap'))
""" +source[source.index('    return choices,im.get_data'):]
change("root='pit'","root='contextpit'")
change("v['dead_source_only']","v['step']")
change('add dword ptr [esp+4],3','add dword ptr [esp+4],4')
change("for profile in profiles:build(profile)","build('am386-dx40')")
change("    # No interpretation", """    main=main.replace('mov [0x400000],eax;add eax,1;pushfd;', 'mov [0x400000],eax;cmp dword ptr [0x800a8],1;jne negstep;add eax,1;jmp save;negstep:mov ebx,eax;add ebx,-1;dec eax;save:pushfd;')
    main=main.replace('mov eax,1;mov ecx,0x400000;', 'mov eax,[0x800a8];mov ecx,0x400000;')
    main=main.replace('mov edx,[0x800ac];xor edx,eax;', 'mov edx,0x33445566;xor edx,eax;')
    main=main.replace('add edx,1;xor edx,[0x400000];','add edx,[0x800a8];xor edx,[0x400000];')
    assert 'negstep:' in main and 'mov eax,[0x800a8];mov ecx' in main
    # No interpretation""")
change("CPL0 IF0, UP ordinary writable 32-bit RAM. Fixed 1 addend. No real NT4 exception, API/OS, driver or physical silicon timing. Dead EAX only for ADD controls.","CPL0 IF0 synthetic comparison of user encodings with LOCK XADD and INC/DEC, artificial EAX kill by MOV. No real NT dispatch, no inference of API savings. Fixed +1/-1 step.")
change("independently of return state in post-check","by checking total expected counts including warmup")
change('Astra: diskless one-CPU dispatch experiment at the NT4 XADD virtual PCs.', 'Astra: contextual 386 locked +/-1, private synthetic supervisor fixture.')
put(D/'userbank.py',source.encode())
check=(D/'check_bank.py').read_text()
check=check.replace("eax=1 if cfg['dead_source_only'] else seed","eax=0x33445566;step=cfg['step']; expected=flags(seed,step)^(16 if step==M else 0)")
check=check.replace('(seed+1)&M','(seed+step)&M').replace('flags(seed),0x90000800','expected,0x90000800')
check=check[:check.index('    pairs=[')]+"""    pairs=[('trap-1','locked-1'),('trap1','locked1')]
"""+check[check.index('    results=[contrast'):]
check=check.replace("analyze(D/'pit'/nm)","analyze(D/'contextpit'/nm)")
put(D/'usercheck.py',check.encode())
subprocess.run([sys.executable,'-B',str(D/'userbank.py')],cwd=ROOT,check=True)

