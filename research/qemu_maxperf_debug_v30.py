"""Exact RF/debug ROM, independent functional check, no disks or display."""
import maxperf_exception_v30 as a
import headless_boot_v14 as h
import hashlib,json
root=a.ROOT;rom=next((a.BENCH/'am386-dx40/roms/machines').rglob('*.bin'));out=root/'reports/maxperf30-debug-qemu486-r3'
original=h.subprocess.Popen
def start(args,**kwargs):
 clean=[];k=0
 while k<len(args):
  if args[k] in ['-drive','-boot']:k+=2;continue
  clean.append(args[k]);k+=1
 return original(clean+['-bios',str(rom),'-no-reboot','-no-shutdown'],**kwargs)
if not out.exists():
 out.mkdir();h.subprocess.Popen=start;h.summary=a.summary;h.qemu(out,10)
r=json.loads((out/'result.json').read_text());assert r['benchmark_marker']=='0x24b0d00d' and r['completed_cases']==9
cs={(q['variant'],q['mode']):[e for e in q['events'] if 0<=e[1]<=8] for q in r['exception_cases']}
for mode in [1,2]:assert next(e for e in cs[1,mode] if e[0]==1 and e[1]==8)==next(e for e in cs[2,mode] if e[0]==1 and e[1]==8)
hits=[len(cs[v,3]) for v in range(3)]
(a.BENCH/'qemu-crosscheck.json').write_text(json.dumps(dict(engine='QEMU TCG 486',invisible=True,ROM_sha256=hashlib.sha256(rom.read_bytes()).hexdigest(),final_state_and_fetch_recovery_passed=True,RF_repeat_hits_old_strict_max=hits,RF_repeat_passed=hits==[2,2,2],physical_hardware_timing=False,scope='Independent engine comparison of same ROM, not a repair for 86Box debug fidelity.'),indent=2)+'\n')
print('QEMU RF hits original/strict/max:',hits,flush=True)
