"""Headless 486 control with disposable disks; not proof of 386 compatibility."""
from pathlib import Path
import subprocess, json, time, sys
ROOT=Path(__file__).resolve().parent
grub='--grub' in sys.argv
long='--long' in sys.argv
out=ROOT/(('reports/qemu-486-grub-long' if long else 'reports/qemu-486-grub-control') if grub else 'reports/qemu-486-control');out.mkdir(exist_ok=True)
assert not (out/'screen.png').exists()
args=[r'C:\Program Files\qemu\qemu-system-i386.exe','-machine','pc,acpi=off','-accel','tcg',
      '-cpu','486','-m','32','-nic','none','-display','none','-serial','none','-vga','std',
      '-qmp','stdio','-boot',('order=c' if grub else 'order=d'),
      '-d','int,guest_errors','-D',str(out/'exceptions.log')]
if grub:
 args+=['-drive',f'file={ROOT / "vm/original-386/boot-cd-classic.img"},if=ide,index=0,format=raw,snapshot=on']
args+=['-drive',f'file={ROOT / "vm/original-386/disk.img"},if=ide,index={1 if grub else 0},format=raw,snapshot=on',
       '-cdrom',str(ROOT.parent/'Windows NT 4.0 - 386 installer experimental.iso')]
p=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                   text=True,creationflags=subprocess.CREATE_NO_WINDOW)
seq=0
def qmp(name,arguments=None):
 global seq
 seq+=1;cmd={'execute':name,'id':seq}
 if arguments is not None:cmd['arguments']=arguments
 p.stdin.write(json.dumps(cmd)+'\n');p.stdin.flush()
 while True:
  line=p.stdout.readline()
  if not line:raise RuntimeError(p.stderr.read())
  obj=json.loads(line)
  if obj.get('id')==seq:
   if 'error' in obj:raise RuntimeError(obj)
   return obj.get('return')
try:
 p.stdout.readline();qmp('qmp_capabilities')
 for checkpoint in range(1,5 if long else 2):
  time.sleep(30);qmp('stop')
  qmp('screendump',{'filename':str(out/f'screen-{checkpoint*30}.png'),'format':'png'})
  print(f'Checkpoint {checkpoint*30}s',flush=True)
  if long and checkpoint<4:qmp('cont')
 qmp('stop')
 report={'registers':qmp('human-monitor-command',{'command-line':'info registers'}),
         'instructions':qmp('human-monitor-command',{'command-line':'x /20i $eip'}),
         'mode':f'QEMU 486 control; {"GRUB hard disk" if grub else "CD direct"} boot; VGA std'}
 qmp('screendump',{'filename':str(out/'screen.png'),'format':'png'})
 qmp('human-monitor-command',{'command-line':f'pmemsave 0 0x2000000 "{(out / "guest-ram.bin").as_posix()}"'})
 (out/'control.json').write_text(json.dumps(report,indent=2))
 print(json.dumps(report,indent=2))
finally:
 if p.poll() is None:
  try:qmp('quit');p.wait(timeout=5)
  except Exception:p.kill();p.wait()
