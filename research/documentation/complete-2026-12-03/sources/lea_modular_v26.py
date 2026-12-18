"""LEA modular truncation: full register inputs, no zero-upper assumption."""
from address_prefix_v26 import *
DEST=ROOT/'prefix-v26/lea-modular'

def synthetic():
 DEST.mkdir(exist_ok=True);rows=[];count=collections.Counter()
 # Every destination r16, all eight 16-bit EA encodings, signed disp8 and
 # disp16 boundaries. Mod=00/rm=6 is absolute; BP uses mod=01/disp=0.
 forms=[]
 for rm in range(8):
  if rm!=6:forms.append((rm,b''))
  else:forms.append((0x46,b'\0'))
  for disp in [-128,-1,0,127]:forms.append((0x40|rm,bytes([disp&255])))
  for disp in [-32768,-129,0,128,32767]:forms.append((0x80|rm,(disp&65535).to_bytes(2,'little')))
 for absolute in [0,1,32768,65535]:forms.append((6,absolute.to_bytes(2,'little')))
 for reg in range(8):
  for mr,disp in forms:
   old=bytes([0x66,0x67,0x8d,mr|(reg<<3)])+disp;opts=variants(old,32);count['original_encodings']+=1
   if not opts:count['no_exact_length_native_alternative']+=1
   for q in opts:
    proof=equivalent(old,bytes.fromhex(q['bytes']));assert proof['proved'],(old.hex(),q,proof)
    rows.append(dict(old=old.hex(),new=q['bytes'],old_asm=text(instructions(old)[0]),new_asm=q['asm'],proof=proof,unconstrained_all_256_GPR_bits=True,zero_upper_precondition=False,operand_destination_bits=16,bytes_recovered=0));count['proved_alternatives']+=1
 # Same truncation law in a genuine default-16 segment, reversed address
 # choice, and removal of both prefixes when a range really proves it.
 controls=[]
 for name,mode,pre,old,new,want in [
  ('User example, arbitrary upper bits',32,'','66678d00','668d0433',True),
  ('Inverse default16, arbitrary upper bits',16,'','678d0433','8d800000',True),
  ('No truncation for EAX',32,'','678d00','8d0433',False),
  ('EAX with real bounded predecessors',32,'and ebx,32767;and esi,32767;','678d00','8d0433',True),
  ('Do not generalize to MOV',32,'','66678b00','668b0433',False),
  ('Both prefixes removable under real zeroing and bounds',32,'and ebx,32767;and esi,32767;xor eax,eax;','66678d00','8d443300',True),
  ('Both prefixes need a justified range',32,'','66678d00','8d443300',False),
 ]:
  prefix=assemble(pre,mode) if pre else b'';proof=equivalent(prefix+bytes.fromhex(old),prefix+bytes.fromhex(new),mode);assert proof['proved']==want,(name,proof);controls.append(dict(name=name,mode=mode,prefix=prefix.hex(),old=old,new=new,proof=proof))
 (DEST/'synthetic.json').write_text(json.dumps(dict(counts=dict(count),alternatives=rows,controls=controls,law='low16((X+Y+D) mod 2^32) = (low16(X)+low16(Y)+D) mod 2^16; write only destination low16 and preserve upper16/EFLAGS. LEA has no data memory access, so DS/SS bases and limits are not EA-equivalence obligations for this instruction.',installed=0),indent=2)+'\n');print('LEA modular forms',dict(count),flush=True)

def binaries():
 DEST.mkdir(exist_ok=True);index=json.loads((ROOT/'prefix-v26/inventory-index.json').read_text());rows=[];counts=collections.Counter()
 sources=[]
 for x in index:
  if x.get('duplicate_of') or not x.get('report'):continue
  data=json.loads(Path(x['report']).read_text())
  for q in data['instructions']:
   if q['address_67'] and q['mnemonic']=='lea':sources.append((x,q,q['default_operand_bits']))
 for x in json.loads((ROOT/'prefix-v26/legacy-objects/summary.json').read_text())['modules']:
  data=json.loads((ROOT/'prefix-v26/legacy-objects'/(x['sha256']+'.json')).read_text())
  for q in data['prefixes']:
   if q['address_67'] and q['mnemonic']=='lea':sources.append((x,q,q['default_bits']))
 for x,q,mode in sources:
  raw=bytes.fromhex(q['bytes']);opts=variants(raw,mode);counts['raw_LEA67_matches']+=1
  for option in opts:
   proof=equivalent(raw,bytes.fromhex(option['bytes']),mode);counts['proved_without_preconditions' if proof['proved'] else 'rejected_without_preconditions']+=1
   rows.append(dict(path=x['path'],source_sha256=x['sha256'],default_mode=mode,location=q.get('file_offset',q.get('object_offset')),old=raw.hex(),new=option['bytes'],old_asm=q['mnemonic']+' '+q['operands'],new_asm=option['asm'],proof=proof,status='symbolic_only_pending_code_references_and_timing' if proof['proved'] else 'rejected',code_identity_proved=False,installed=False))
 (DEST/'binary-candidates.json').write_text(json.dumps(dict(counts=dict(counts),candidates=rows,installed=0,limits='Full media raw decode, including NE/LE/LX. Values and per-instruction boundaries proven without upper-zero assumptions when destination truncates. No raw match is automatically treated as code or patched. NE/LE loader mode, relocations, all references and timing remain release gates.'),indent=2)+'\n');print('LEA binary matches',dict(counts),flush=True)

if __name__=='__main__':synthetic();binaries()
