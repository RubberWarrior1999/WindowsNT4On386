"""Invisible CD boot checks using disposable disks and no desktop activation."""
from pathlib import Path
import hashlib, json, queue, re, shutil, struct, subprocess, sys, threading, time, uuid
ROOT=Path(__file__).resolve().parent
from inspect_installed_boot import FAT16
from headless_boot_v14 import summary as base_summary
from make_fast_cas_iso import WORK, FAST, digest

ISO=ROOT.parent/'Windows NT 4.0 - 386 v21 fast CAS experimental.iso'
VM=ROOT/'vm/iso-v21-386'


def summary(data):
    result=base_summary(data,payload_dir=FAST)
    if result.get('kernel_present'):
        from verify_runtime_v17 import PresentCapture
        import pefile
        c=PresentCapture.__new__(PresentCapture);c.data=data;c.base=int(result['kernel_base'],16)
        m=json.loads((FAST/'cas.json').read_text());p=pefile.PE(str(FAST/'ntoskrnl.exe'))
        for key,rva,size in [('fast_gate_exact',m['fast_rva'],m['fast_size']),
                             ('qsi_detour_exact',m['kernel']['qsi_entry_rva'],6)]:
            try:result[key]=c.read(c.base+rva,size)==p.get_data(rva,size)
            except ValueError:result[key]=False
    return result


def prepare():
    assert not VM.exists();VM.mkdir();(VM/'nvr').mkdir()
    source=ROOT/'vm/original-386'
    shutil.copyfile(source/'boot-cd-classic.img',VM/'boot-cd-classic.img')
    shutil.copyfile(source/'nvr/asus386.nvr',VM/'nvr/asus386.nvr')
    boot=FAT16(VM/'boot-cd-classic.img');entry=boot.files['/MENU.LST'];old=boot.content('/MENU.LST')
    new=old.replace(b'timeout 2',b'timeout 0').replace(b'default 0',b'default 1')
    assert new!=old and len(new)==len(old)
    cap=boot.spc*boot.bps;starts=[boot.dataat+(c-2)*cap for c in boot.clusters(entry['cluster'])];boot.close()
    with (VM/'boot-cd-classic.img').open('r+b') as f:
        for n,at in enumerate(starts):
            chunk=new[n*cap:(n+1)*cap]
            if chunk:f.seek(at);f.write(chunk)
    with (VM/'blank.img').open('xb') as f:f.truncate(1024*16*63*512)
    config=(source/'86box.cfg').read_text(encoding='utf-8-sig')
    config=config.replace('disk-386-v20.img','blank.img')
    config=re.sub(r'(?m)^uuid\s*=.*$','uuid = '+str(uuid.uuid4()),config)
    config += '\n[CD-ROM 1]\n\n' if '[CD-ROM 1]' not in config else ''
    # These settings belong to the common storage section, as in the original v12 config.
    config=config.replace('cdrom_01_speed = 24','cdrom_01_speed = 24\ncdrom_01_image_path = '+ISO.as_posix())
    (VM/'86box.cfg').write_text(config,encoding='utf-8')
    report=dict(vm=str(VM),iso=str(ISO),iso_sha256=digest(ISO),
        active_disk_sha256=digest(source/'disk-386-v20.img'),active_config_sha256=digest(source/'86box.cfg'),
        boot_source_sha256=digest(source/'boot-cd-classic.img'),active_vm_unchanged=True)
    (WORK/'cd-test-preparation.json').write_text(json.dumps(report,indent=2)+'\n')
    print('Prepared isolated CD boot:',VM,flush=True)


def qemu_cd(label,seconds):
    out=ROOT/'reports'/label;assert not out.exists();out.mkdir()
    blank=VM/'blank486.img'
    assert not blank.exists()
    with blank.open('xb') as f:f.truncate(1024*16*63*512)
    args=[r'C:\Program Files\qemu\qemu-system-i386.exe','-machine','pc,acpi=off','-accel','tcg','-cpu','486','-m','32',
          '-nic','none','-display','none','-serial','none','-vga','std','-qmp','stdio','-boot','order=d',
          '-drive',f'file={blank.as_posix()},if=ide,index=0,format=raw,snapshot=on',
          '-cdrom',str(ISO)]
    errors=(out/'stderr.txt').open('w');process=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
        stderr=errors,text=True,encoding='utf-8',errors='replace',creationflags=subprocess.CREATE_NO_WINDOW)
    lines=queue.Queue()
    def reader():
        for line in process.stdout:
            try:lines.put(json.loads(line))
            except json.JSONDecodeError:pass
    threading.Thread(target=reader,daemon=True).start();seq=0
    def cmd(name,args=None):
        nonlocal seq
        seq+=1;request=dict(execute=name,id=seq)
        if args is not None:request['arguments']=args
        process.stdin.write(json.dumps(request)+'\n');process.stdin.flush()
        while True:
            obj=lines.get(timeout=15)
            if obj.get('id')==seq:
                if 'error' in obj:raise RuntimeError(obj)
                return obj.get('return')
    try:
        assert 'QMP' in lines.get(timeout=15);cmd('qmp_capabilities')
        for n in range(seconds//10):
            time.sleep(10)
            assert process.poll() is None
            if (n+1)%3==0:print('Invisible CD486 checkpoint',(n+1)*10,flush=True)
        cmd('stop');target=out/'guest-ram.bin'
        cmd('human-monitor-command',{'command-line':f'pmemsave 0 0x2000000 "{target.as_posix()}"'})
        result=summary(target.read_bytes())
        result.update(engine='QEMU',cpu='486',invisible=True,disposable_disk_snapshots=True,iso_sha256=digest(ISO),
                      registers=cmd('human-monitor-command',{'command-line':'info registers'}))
        (out/'result.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2),flush=True)
    finally:
        if process.poll() is None:
            try:cmd('quit');process.wait(timeout=5)
            except Exception:process.kill();process.wait()
        errors.close()


if __name__=='__main__':
    mode=sys.argv[1]
    if mode=='prepare':prepare()
    elif mode=='386':
        import boot_86box_private_v14 as private
        sys.argv=[sys.argv[0],sys.argv[2],sys.argv[3]]
        private.main(vm_dir=VM,summary_fn=summary,post_logon_seconds=0)
    elif mode=='486':qemu_cd(sys.argv[2],int(sys.argv[3]))
    else:raise ValueError(mode)
