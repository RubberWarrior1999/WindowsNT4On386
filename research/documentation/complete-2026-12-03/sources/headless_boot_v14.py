"""Invisible boot checks only: QEMU display=none or Qt offscreen 86Box.

No visible window, GUI input, authentication, screenshots or live-disk writes
outside the isolated test copy. QEMU uses disposable snapshots.
"""
from pathlib import Path
import sys,json,subprocess,os,time,hashlib,struct,queue,threading
ROOT=Path(__file__).resolve().parent;VM=ROOT/'vm/static-v14-386'
sys.path[:0]=[str(ROOT.parent/'xp486-cpuid'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
def summary(data,payload_dir=None):
    p=pefile.PE(data=((payload_dir or ROOT/'kernel-386-v14')/'ntoskrnl.exe').read_bytes());base=0x80100000
    def physical(va,cr3=0x30000):
        pd=struct.unpack_from('<I',data,cr3+(va>>22)*4)[0]
        if not pd&1:raise ValueError('PDE not present')
        if pd&0x80:return (pd&0xffc00000)+(va&0x3fffff)
        pt=struct.unpack_from('<I',data,(pd&~4095)+((va>>12)&1023)*4)[0]
        if not pt&1:raise ValueError('PTE not present')
        result=(pt&~4095)+(va&4095)
        if result>=len(data):raise ValueError('Physical address outside RAM')
        return result
    def read(va,n,cr3=0x30000):
        out=bytearray()
        while n:
            k=min(n,4096-(va&4095));at=physical(va,cr3);out.extend(data[at:at+k]);va+=k;n-=k
        return bytes(out)
    def val(va):return int.from_bytes(read(va,4),'little')
    result={'ram_sha256':hashlib.sha256(data).hexdigest()}
    try:
        for candidate in [0x80100000,0x80400000]:
            try:
                header=read(candidate,512)
                assert header[:2]==b'MZ'
                peoff=int.from_bytes(header[0x3c:0x40],'little')
                actual=int.from_bytes(read(candidate+peoff+8,4),'little')
                assert actual==p.FILE_HEADER.TimeDateStamp
                base=candidate;break
            except (ValueError,AssertionError,struct.error):continue
        else:raise ValueError('Patched-kernel timestamp not mapped at expected NT bases')
        ex={s.name.decode():s.address+base for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
        result['kernel_present']=True;result['kernel_base']=hex(base)
        # These newly emitted PIC helper bytes prove this is the patched image,
        # not merely another kernel with the same original linker timestamp.
        helper=ex['I386StaticCpuCompatible']
        result['static_helper_exact']=read(helper,32)==p.get_data(helper-base,32)
        result['bugcheck']=[hex(x) for x in struct.unpack('<5I',read(ex['KiBugCheckData'],20))]
        head=ex['PsInitialSystemProcess'];system=val(head);rows=[];ep=system;seen=set()
        while ep and ep not in seen and len(rows)<100:
            if read(ep,1)!=b'\x03':break
            seen.add(ep);name=read(ep+0x1dc,16).split(b'\0')[0].decode('ascii','replace')
            rows.append({'name':name,'eprocess':hex(ep),'exit_status':hex(val(ep+0x68))})
            ep=val(ep+0x98)-0x98
        result['processes']=rows
    except Exception as e:result['analysis_error']=str(e)
    # Physical VGA text RAM is guest diagnostic output, not a host screenshot.
    result['guest_text_diagnostic']='\n'.join(''.join(chr(data[0xb8000+y*160+x*2]) if 32<=data[0xb8000+y*160+x*2]<127 else ' ' for x in range(80)).rstrip() for y in range(25)).strip()
    return result
def qemu(out,seconds,disk_name=None):
    disk=disk_name or ('disk-386-v13.img' if VM.name=='original-386' else 'disk-386-v14.img')
    args=[r'C:\Program Files\qemu\qemu-system-i386.exe','-machine','pc,acpi=off','-accel','tcg','-cpu','486','-m','32',
          '-nic','none','-display','none','-serial','none','-vga','std','-qmp','stdio','-boot','order=c',
          '-drive',f'file={(VM/"boot-cd-classic.img").as_posix()},if=ide,index=0,format=raw,snapshot=on',
          '-drive',f'file={(VM/disk).as_posix()},if=ide,index=1,format=raw,snapshot=on']
    errors=(out/'stderr.txt').open('w',encoding='utf-8');p=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=errors,
        text=True,encoding='utf-8',errors='replace',creationflags=subprocess.CREATE_NO_WINDOW)
    lines=queue.Queue()
    def reader():
        for line in p.stdout:
            try:lines.put(json.loads(line))
            except json.JSONDecodeError:pass
    threading.Thread(target=reader,daemon=True).start();seq=0
    def cmd(name,args=None):
        nonlocal seq
        seq+=1;request={'execute':name,'id':seq}
        if args is not None:request['arguments']=args
        p.stdin.write(json.dumps(request)+'\n');p.stdin.flush()
        while True:
            obj=lines.get(timeout=15)
            if obj.get('id')==seq:
                if 'error' in obj:raise RuntimeError(obj)
                return obj.get('return')
    try:
        greeting=lines.get(timeout=15);assert 'QMP' in greeting;cmd('qmp_capabilities')
        for n in range(max(1,seconds//10)):
            time.sleep(10)
            if p.poll() is not None:raise RuntimeError('QEMU exited')
            print('Invisible QEMU 486 checkpoint',(n+1)*10,'seconds',flush=True)
        cmd('stop');registers=cmd('human-monitor-command',{'command-line':'info registers'})
        target=out/'guest-ram.bin';cmd('human-monitor-command',{'command-line':f'pmemsave 0 0x2000000 "{target.as_posix()}"'})
        result=summary(target.read_bytes());result.update(engine='QEMU',cpu='486',invisible=True,registers=registers,
                         stopped_snapshot=True,disposable_disk_snapshots=True)
        (out/'result.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2),flush=True)
    finally:
        if p.poll() is None:
            try:cmd('quit');p.wait(timeout=5)
            except Exception:p.kill();p.wait()
        errors.close()
def box(out,seconds):
    # If the bundled Qt lacks offscreen support it exits before opening a
    # window; never fall back to the visible windows platform.
    env=dict(os.environ,QT_QPA_PLATFORM='offscreen')
    args=[str(ROOT/'emulator52/86Box.exe'),'-P',str(VM),'-L',str(out/'86box.log')]
    with (out/'stdout.txt').open('w') as stdout,(out/'stderr.txt').open('w') as stderr:
        p=subprocess.Popen(args,cwd=ROOT/'emulator52',env=env,stdout=stdout,stderr=stderr,creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            for n in range(max(1,seconds//10)):
                time.sleep(10)
                if p.poll() is not None:
                    report={'engine':'86Box','invisible':True,'offscreen_available':False,'exit_code':p.returncode}
                    (out/'result.json').write_text(json.dumps(report,indent=2)+'\n');print(report,flush=True);return
                print('Invisible 86Box checkpoint',(n+1)*10,'seconds',flush=True)
            import probe_private_guest_v14 as probe
            h=probe.k.OpenProcess(0x410,False,p.pid)
            if not h:raise OSError('Cannot inspect own offscreen test process')
            try:
                size=32<<20;candidates=[r for r in probe.regions(h) if r.Type==0x20000 and r.Protect==4 and size<=r.RegionSize<=size+4096]
                assert len(candidates)==1,'No unique guest RAM allocation'
                base=candidates[0].BaseAddress;data=b''.join(probe.read(h,base+i,min(1<<20,size-i)) for i in range(0,size,1<<20))
                (out/'guest-ram.bin').write_bytes(data);result=summary(data)
                result.update(engine='86Box',cpu='Am386DX40',invisible=True,stopped_snapshot=False)
                (out/'result.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2),flush=True)
            finally:probe.k.CloseHandle(h)
        finally:
            if p.poll() is None:p.terminate();p.wait(timeout=10)
def main():
    global VM
    engine=sys.argv[1];seconds=int(sys.argv[2]) if len(sys.argv)>2 else 60
    label=sys.argv[3] if len(sys.argv)>3 else engine+'-static-v14'
    if len(sys.argv)>4:
        assert sys.argv[4].replace('-','').isalnum();VM=ROOT/'vm'/sys.argv[4]
    assert label.replace('-','').isalnum();out=ROOT/'reports'/label;assert not out.exists();out.mkdir()
    (qemu if engine=='qemu' else box)(out,seconds)
if __name__=='__main__':main()
