from v52_common import *
def main():
    source=ROOT/'compact_evidence_v52.py';text=source.read_text()
    text=text.replace("inventory('before-compaction')","inventory('before-compaction-r2')")
    a="""        if(old.st_dev,old.st_ino)!=(parent.st_dev,parent.st_ino):
            temporary=target.with_name(target.name+'.dedup-link');assert not temporary.exists()
            os.link(source,temporary);os.replace(temporary,target)
        assert sha(target)==digest and os.path.samefile(source,target)
        dedup.append(dict(source=str(source.relative_to(ROOT)),target=str(target.relative_to(ROOT)),sha256=digest,
          previous_physical=physical(source),same_inode_verified=True,protected_source_bytes_not_modified=True))"""
    b="""        if source.is_relative_to(PREV):
            # Refer to the sealed file instead of creating a writable alias of
            # protected evidence. Only the verified, redundant new copy goes.
            target.unlink()
            assert sha(source)==digest
            dedup.append(dict(source=str(source.relative_to(ROOT)),removed_redundant_copy=str(target.relative_to(ROOT)),sha256=digest,
              method='sealed reference, no protected hardlink metadata changed',unique_evidence_removed=False))
            continue
        if(old.st_dev,old.st_ino)!=(parent.st_dev,parent.st_ino):
            temporary=target.with_name(target.name+'.dedup-link');assert not temporary.exists()
            os.link(source,temporary);os.replace(temporary,target)
        assert sha(target)==digest and os.path.samefile(source,target)
        dedup.append(dict(source=str(source.relative_to(ROOT)),target=str(target.relative_to(ROOT)),sha256=digest,
          previous_physical=physical(source),same_inode_verified=True,protected_source_bytes_not_modified=True))"""
    assert text.count(a)==1;text=text.replace(a,b)
    put(ROOT/'compact_evidence_r2_v52.py',text.encode())
    emit('compaction-r1-classification.json',dict(completed=False,
      reason='Sandbox denied hardlink creation from the protected v51 provider; no source bytes changed and no compression was attempted.',
      auto_review_rejection=False,safe_alternative='Use the sealed reference and remove only its hash-verified redundant new copy; hardlink only new v52 lab binaries.',
      source_sha256=sha(source),alternative_sha256=sha(ROOT/'compact_evidence_r2_v52.py')))
if __name__=='__main__':main()
