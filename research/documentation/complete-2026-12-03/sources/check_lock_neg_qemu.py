"""Independent invisible bare-metal CPL3 check of LOCK NEG flags on QEMU 486."""
from pathlib import Path
import sys,struct,json,subprocess,time,queue,threading
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'reports/atomic-folds-study'
sys.path.insert(0,str(ROOT/'tools/python'))
from keystone import Ks,KS_ARCH_X86,KS_MODE_16,KS_MODE_32
def asm(s,bits,at):return bytes(Ks(KS_ARCH_X86,KS_MODE_16 if bits==16 else KS_MODE_32).asm(s,addr=at)[0])
def descriptor(access):return struct.pack('<HHBBBB',0xffff,0,0,access,0xcf,0)
def main():
    OUT.mkdir(exist_ok=True);boot=bytearray(512)
    real=asm('cli; xor ax,ax; mov ds,ax; mov ss,ax; mov sp,0x7c00; lgdt [0x7dd0]; mov eax,cr0; or eax,1; mov cr0,eax;',16,0x7c00)
    real+=b'\x66\xea'+struct.pack('<IH',0x7c40,8);assert len(real)<=0x40;boot[:len(real)]=real
    kernel=asm('mov ax,0x10; mov ds,ax; mov es,ax; mov ss,ax; mov esp,0x90000; push 0x23; push 0x80000; push 2; push 0x1b; push 0x7ce0; iretd;',32,0x7c40)
    assert len(kernel)<=0xa0;boot[0x40:0x40+len(kernel)]=kernel
    source='''mov ax,0x23; mov ds,ax; mov es,ax;
    mov dword ptr [0x7000],1; lock neg dword ptr [0x7000]; pushfd; pop eax; mov [0x7004],eax;
    mov dword ptr [0x7008],1; neg dword ptr [0x7008]; pushfd; pop eax; mov [0x700c],eax;
    mov ax,cs; movzx eax,ax; mov [0x7010],eax;
    mov dword ptr [0x701c],0xc0dec0de; spin: jmp spin;'''
    user=asm(source,32,0x7ce0);assert len(user)<=0xc0;boot[0xe0:0xe0+len(user)]=user
    gdt=bytes(8)+descriptor(0x9a)+descriptor(0x92)+descriptor(0xfa)+descriptor(0xf2)
    boot[0x1a0:0x1a0+len(gdt)]=gdt;boot[0x1d0:0x1d6]=struct.pack('<HI',39,0x7da0);boot[510:]=b'\x55\xaa'
    image=OUT/'ring3-neg-test.img';image.write_bytes(bytes(boot)+bytes(1474560-512));(OUT/'qemu-neg-payload.asm').write_text(source+'\n')
    args=[r'C:\Program Files\qemu\qemu-system-i386.exe','-machine','pc,acpi=off','-accel','tcg','-cpu','486','-m','16','-nic','none','-display','none','-serial','none','-qmp','stdio','-boot','order=a',
          '-drive',f'file={image.as_posix()},if=floppy,format=raw','-no-reboot']
    errors=(OUT/'qemu-neg-stderr.txt').open('w');p=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=errors,text=True,creationflags=subprocess.CREATE_NO_WINDOW)
    lines=queue.Queue()
    def reader():
        for line in p.stdout:
            try:lines.put(json.loads(line))
            except json.JSONDecodeError:pass
    threading.Thread(target=reader,daemon=True).start();seq=0
    def command(name,args=None):
        nonlocal seq
        seq+=1;obj={'execute':name,'id':seq}
        if args is not None:obj['arguments']=args
        p.stdin.write(json.dumps(obj)+'\n');p.stdin.flush()
        while True:
            r=lines.get(timeout=10)
            if r.get('id')==seq:
                if 'error' in r:raise RuntimeError(r)
                return r.get('return')
    try:
        assert 'QMP' in lines.get(timeout=10);command('qmp_capabilities');done=False
        for n in range(15):
            time.sleep(1);text=command('human-monitor-command',{'command-line':'xp /8wx 0x7000'})
            if 'c0dec0de' in text.lower():done=True;break
        assert done,('Test marker not reached',text)
        command('stop');dump=OUT/'qemu-neg-data.bin';command('human-monitor-command',{'command-line':f'pmemsave 0x7000 0x20 "{dump.as_posix()}"'})
        values=struct.unpack('<8I',dump.read_bytes());assert values[0]==values[2]==0xffffffff and values[4]==0x1b and values[7]==0xc0dec0de
        result={'engine':'QEMU TCG 486','cpl':3,'iopl':(values[1]>>12)&3,'invisible':True,
                'lock_neg_value':hex(values[0]),'lock_neg_flags':hex(values[1]),'neg_value':hex(values[2]),'neg_flags':hex(values[3]),
                'expected_arithmetic_flags':'0x95','passed':values[1]&0x8d5==values[3]&0x8d5==0x95,
                'windows_vm_used':False,'limitations':'Bare protected mode, flat user segments, paging disabled; validates instruction flags and CPL only.'}
        (OUT/'qemu-neg-result.json').write_text(json.dumps(result,indent=2)+'\n');print(result,flush=True);assert result['passed']
    finally:
        if p.poll() is None:
            try:command('quit');p.wait(timeout=5)
            except Exception:p.kill();p.wait()
        errors.close();assert image.resolve().is_relative_to(OUT.resolve());image.unlink()
if __name__=='__main__':main()
