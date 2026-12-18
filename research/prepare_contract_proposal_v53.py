from v53_common import *
def main():
    deltas=[]
    for module in ['gdi32.dll','ddraw.dll']:
        row=next(r for r in read(ROOT/'performance-v50/arithmetic-admission.json')['rows']if r['module']==module)
        path=REF/'consumer-images'/module;raw=path.read_bytes();image=pe(raw)
        assert sha(path)==row['source_sha256'];recipe=row['compact_patch_recipe'];at=recipe['offset']
        old=bytes.fromhex(recipe['old']);new=bytes.fromhex(recipe['new']);assert raw[at:at+len(old)]==old
        changed=bytearray(raw);changed[at:at+len(old)]=new;checksum=image.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
        struct.pack_into('<I',changed,checksum,0);struct.pack_into('<I',changed,checksum,pe(bytes(changed)).generate_checksum())
        digest=hashlib.sha256(changed).hexdigest();assert digest==row['hypothetical_patched_sha256']
        assert all(a==b or at<=i<at+len(old)or checksum<=i<checksum+4 for i,(a,b)in enumerate(zip(raw,changed)))
        deltas.append(dict(module=module,source_sha256=sha(path),hypothetical_patched_sha256=digest,
          code_file_offset=at,code_RVA=row['rva'],old=old.hex(),new=new.hex(),checksum_file_offset=checksum,
          old_checksum=raw[checksum:checksum+4].hex(),new_checksum=changed[checksum:checksum+4].hex(),
          PE_length_unchanged=True,binary_written=False,admitted=False))
    emit('proposal-candidate-deltas.json',dict(status='DRAFT_NOT_ADOPTED',candidates=deltas,
      proposal_sha256=sha(OUT/'PROPUESTA-CONTRATO-PERFORMANCE-ES.md'),
      current_profile_unchanged=True,Strict_unchanged=True,approval_pending=True))
    emit('contract-decision.json',dict(status='PENDING_EXPLICIT_USER_DECISION',
      proposed_profile='Performance-R53',current_profile='Performance pre-v53',
      proposal_sha256=sha(OUT/'PROPUESTA-CONTRATO-PERFORMANCE-ES.md'),
      known_GDI_alias_incompatibility_preserved=True,no_candidate_automatically_admitted=True,
      source_instruction='User v53 section 1: No cambies unilateralmente el contrato vigente para aprobar GDI32. Presenta primero una propuesta formal.'))
    print('Formal draft and exact candidate deltas published; no contract adopted and no patch integrated',flush=True)
if __name__=='__main__':main()
