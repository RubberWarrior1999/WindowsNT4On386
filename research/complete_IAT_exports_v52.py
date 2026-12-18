"""Resolve the four ADVAPI32 references from the preserved provider, without copying it."""
from v52_common import *
def main():
    old=read(OUT/'GDI-entry-refinement-r1.json');provider=PREV/'sources/advapi32.dll';image=pe(provider.read_bytes())
    groups=old['named_IAT_providers'];additions=[]
    for r in groups:
        if r['export_found']:continue
        assert r['module']=='advapi32.dll'
        exp=next(e for e in image.DIRECTORY_ENTRY_EXPORT.symbols if e.name and e.name.decode()==r['name'])
        r.update(provider_path=str(provider.relative_to(ROOT)),provider_sha256=sha(provider),export_found=True,
          export_rva=exp.address,forwarder=exp.forwarder.decode()if exp.forwarder else None)
        additions.append(r)
    assert sum(r['sites']for r in groups if r['export_found'])==730
    emit('GDI-IAT-export-resolution.json',dict(parent_sha256=sha(OUT/'GDI-entry-refinement-r1.json'),
      groups=groups,sites_resolved=730,additional_references=additions,
      meaning='All named PE imports exist in the retained provider images. Loaded binding epochs and indirect callbacks are not inferred from this static result.',
      loaded_binding_closure=False,system_admitted=False))
    print('Named exports resolved for all 730 IAT transfer sites; no new binary copied',flush=True)
if __name__=='__main__':main()
