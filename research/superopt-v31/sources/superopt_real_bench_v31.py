"""Real complete windows, same executable RAM address, all seven GPRs free.

Common CALL/RET, register seeds, output capture and memory loop control are
included equally. They do not appear in a proposed binary replacement.
"""
import superopt_bench_v31 as sb
from superopt_v31 import *
import struct,statistics,csv
b=sb.b;b.BENCH=DEST/'real-bench';BASE=0x30000

def cases():
 rows=[];previous=json.loads((ROOT/'lea-sequence-v29/candidates.json').read_text())['windows']
 for label,pc in [('WIN32K-round-mask',0x35064),('GDI32-dec-compare',0x1ed77),('WIN32K-two-LEA-order',0x51b27)]:
  r=next(r for r in previous if r['location']==pc and r['alternatives']);a=bytes.fromhex(r['old']);c=bytes.fromhex(r['alternatives'][0]['new']);assert proof(a,c)['proved'];rows.append(dict(name=label,old=a.hex(),new=c.hex(),path=r['path'],rva=pc))
 r=next(r for r in json.loads((DEST/'candidates.json').read_text()) if r.get('alternatives'))
 a=bytes.fromhex(r['old']);c=bytes.fromhex(r['alternatives'][0]['new']);assert proof(a,c)['proved'];rows.append(dict(name='WIN32K-known-bits-MOVZX',old=a.hex(),new=c.hex(),path=r['path'],rva=r['location']))
 a=bytes.fromhex('33db668bda83e30f');c=bytes.fromhex('89d383e30f');assert proof(a,c)['proved'];rows.append(dict(name='Boolean-canonical-compact',old=a.hex(),new=c.hex(),path='prior admitted family; canonical compact variant not installed',rva=None))
 return rows
ROWS=cases()

def build():
 b.CASES=[];b.build();code='''mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov esp,0x90000;cld;cli;
 mov [0x80008],edx;mov dword ptr [0x80000],0x31b00001;mov dword ptr [0x80004],0;
 mov al,0x34;out 0x43,al;xor al,al;out 0x40,al;out 0x40,al;''';records=[]
 for case,r in enumerate(ROWS):
  for block in range(16):
   variant=(block^(block>>1))&1;raw=bytes.fromhex(r['new'] if variant else r['old'])+b'\xc3';n=len(records);output=0x81000+n*64
   for off,byte in enumerate(raw):code+=f'mov byte ptr [{BASE+off}],{byte};'
   code+=f'''mov dword ptr [0x83004],2000;call clock;mov [0x83000],eax;loop{n}:
   mov eax,0x12345678;mov ebx,0x87654321;mov ecx,0x23456789;mov edx,0xfedcba98;
   mov esi,0x3456789a;mov edi,0x76543210;mov ebp,0x456789ab;push 0xcd7;popfd;call {BASE};'''
   for j,reg in enumerate(['eax','ebx','ecx','edx','esi','edi','ebp']):code+=f'mov [{0x84000+j*4}],{reg};'
   code+=f'''pushfd;pop dword ptr [0x8401c];dec dword ptr [0x83004];jnz loop{n};
   call clock;mov edx,[0x83000];sub edx,eax;and edx,65535;mov [{output}],edx;mov dword ptr [{output+4}],{variant};'''
   for j in range(8):code+=f'mov eax,[{0x84000+j*4}];mov [{output+8+j*4}],eax;'
   code+='inc dword ptr [0x80004];';records.append(dict(case=case,block=block,variant=variant,address=output,operations=2000))
 code+='''mov dword ptr [0x80000],0x24b0d00d;stop:hlt;jmp stop;
 clock:xor eax,eax;out 0x43,al;in al,0x40;mov ah,al;in al,0x40;xchg al,ah;movzx eax,ax;ret;'''
 payload=bytearray(core.assemble(code,0x10000));assert len(payload)<0xe000;size=len(payload);payload.extend(bytes(0xe000-len(payload)));payload.extend(bytes.fromhex('0000000000000000ffff0000009acf00ffff00000092cf00'))
 for cpu in b.PROFILES:
  romfile=next((b.BENCH/cpu['name']/'roms/machines'/cpu['machine']).glob('*.bin'));rom=bytearray(romfile.read_bytes()[:65536]);rom[0x1000:0x1000+len(payload)]=payload;romfile.write_bytes(bytes(rom) if cpu['machine']=='asus386' else bytes(rom)*2)
 m=json.loads((b.BENCH/'manifest.json').read_text());m.update(cases=ROWS,records=records,assembly=code,ROM_sha256=core.sha(rom),payload_code_size=size,harness_revision=1);(b.BENCH/'manifest.json').write_text(json.dumps(m,indent=2)+'\n');print('Real-window ROM built',size,flush=True)

def summary(data):
 marker,count=struct.unpack_from('<II',data,0x80000);meta=json.loads((b.BENCH/'manifest.json').read_text());rows=[]
 if marker==0x24b0d00d:
  for r in meta['records']:
   values=struct.unpack_from('<10I',data,r['address']);assert values[1]==r['variant'];rows.append(dict(**r,ticks=values[0],registers=values[2:9],eflags=values[9]))
 return dict(bugcheck=['0x0'],benchmark_marker=hex(marker),completed_records=count,reset_EDX_signature=hex(struct.unpack_from('<I',data,0x80008)[0]),microbench=rows,processes=[])

def analyze():
 m=json.loads((b.BENCH/'manifest.json').read_text());rows=[]
 for cpu in b.PROFILES:
  p=ROOT/'reports'/('SUPEROPT31-real-'+cpu['name'])/'result.json';r=json.loads(p.read_text());assert r['benchmark_marker']=='0x24b0d00d' and r['completed_records']==len(m['records'])
  for case,c in enumerate(m['cases']):
   rec=[q for q in r['microbench'] if q['case']==case];assert len({tuple(q['registers']) for q in rec})==1,(cpu['name'],c['name'])
   contract=proof(bytes.fromhex(c['old']),bytes.fromhex(c['new']));assert contract['proved'];bits={'CF':0,'PF':2,'AF':4,'ZF':6,'SF':7,'OF':11};flagmask=0x003f7fd7
   for f in contract['undefined_flags']:flagmask&=~(1<<bits[f])
   assert len({q['eflags']&flagmask for q in rec})==1,(cpu['name'],c['name'],'flags')
   a=[q['ticks'] for q in rec if q['variant']==0];bb=[q['ticks'] for q in rec if q['variant']==1];old,new=statistics.median(a),statistics.median(bb)
   rows.append(dict(cpu=cpu['name'],case=c['name'],path=c['path'],rva=c['rva'],old=c['old'],new=c['new'],old_bytes=len(bytes.fromhex(c['old'])),new_bytes=len(bytes.fromhex(c['new'])),old_median_PIT_ticks=old,new_median_PIT_ticks=new,
    emulated_cycles_saved=(old-new)*cpu['speed']/(1193182*2000),selection='faster' if max(bb)<min(a) else 'slower' if min(bb)>max(a) else 'not separated',all_registers_and_defined_flags_equal=True))
 (b.BENCH/'results.json').write_text(json.dumps(dict(passed=True,results=rows,total_samples=5*len(m['records']),limits='86Box/PIT low-RAM experiment, full sequences at identical executable address. Shared CALL/RET, seeds, output captures and memory loop overhead are equal and included. No binary compaction or NT4-wide performance inferred.'),indent=2)+'\n')
 with (b.BENCH/'results.csv').open('w',newline='') as f:
  w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
 print('Real complete windows measured and full result state checked',len(rows),flush=True)
if __name__=='__main__':
 if len(sys.argv)==1:build()
 elif sys.argv[1]=='analyze':analyze()
 else:
  import boot_86box_private_v14 as h
  name=sys.argv[1];assert json.loads((b.BENCH/'manifest.json').read_text())['harness_revision']==1
  sys.argv=[sys.argv[0],'SUPEROPT31-real-'+name,'90'];h.main(vm_dir=b.BENCH/name,summary_fn=summary,stop_when=lambda r:r['benchmark_marker']=='0x24b0d00d',cpu_label=name)
