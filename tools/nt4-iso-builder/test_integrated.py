"""Integrated-resource and source-referenced delta contracts."""
from pathlib import Path
import json,tempfile,unittest,zipfile,zlib
from unittest.mock import patch
from nt4iso.engine import Builder,BLOCK,digest,sha,package_manifest,integrated_package,load_profile
from nt4iso.synthetic import fixture
APP=Path(__file__).resolve().parent

def v2_fixture(root,invalid=None,extend=False):
    source,target,old,profile=fixture(root)
    with zipfile.ZipFile(old)as z:m=json.loads(z.read('manifest.json'))
    m['format']='nt4on386-iso-xor-v2';packed=bytearray()
    for r in m['blocks']:
        r['source_offset']=0
        n=r['bytes'];raw=target.read_bytes()[r['offset']:r['offset']+n];base=source.read_bytes()[:n]
        xor=bytes(a^b for a,b in zip(raw,base));data=zlib.compress(xor)
        r.update(packed_offset=len(packed),packed_bytes=len(data),xor_sha256=sha(xor));packed.extend(data)
    if invalid is not None:m['blocks'][0]['source_offset']=invalid
    if extend:
        profile['target']=dict(profile['target'],bytes=2*source.stat().st_size);m['target']=profile['target']
    output=root/'v2.nt4patch'
    with zipfile.ZipFile(output,'x')as z:z.writestr('manifest.json',json.dumps(m));z.writestr('delta.bin',packed)
    profile['package']=dict(bytes=output.stat().st_size,sha256=digest(output))
    return source,target,output,profile

class IntegratedTests(unittest.TestCase):
    def test_resource_identity_and_format(self):
        p=integrated_package(APP);m=package_manifest(p,load_profile(APP))
        self.assertEqual(m['format'],'nt4on386-iso-xor-v2');self.assertTrue(all('source_offset'in r for r in m['blocks']))
    def test_v2_uses_displaced_original_reference(self):
        with tempfile.TemporaryDirectory()as t:
            root=Path(t);s,target,p,profile=v2_fixture(root)
            with patch.object(Builder,'guard',return_value=None):Builder(APP,s,p,root/'work',root/'out.iso',profile=profile,log=lambda x:None).run()
            self.assertEqual((root/'out.iso').read_bytes(),target.read_bytes())
    def test_v2_rejects_reference_outside_original(self):
        with tempfile.TemporaryDirectory()as t:
            s,target,p,profile=v2_fixture(Path(t),invalid=-1)
            with self.assertRaisesRegex(ValueError,'Referencia de origen'):package_manifest(p,profile)
    def test_v2_requires_reference_for_added_blocks(self):
        with tempfile.TemporaryDirectory()as t:
            root=Path(t);s,target,p,profile=v2_fixture(root,extend=True)
            with patch.object(Builder,'guard',return_value=None):
                b=Builder(APP,s,p,root/'work',root/'out.iso',profile=profile,log=lambda x:None)
                with self.assertRaisesRegex(ValueError,'Falta referencia'):b.run()
            self.assertFalse((root/'out.iso').exists());self.assertTrue((root/'out.iso.partial').exists())
    def test_cli_needs_no_external_patch_argument(self):
        import nt4iso.cli as cli
        with patch.object(cli,'Builder')as mocked:
            mocked.return_value.run.return_value={'complete':True}
            self.assertEqual(cli.execute(APP,['--source','original.iso','--work','new-work','--output','new.iso'],emit=lambda x:None),0)
            self.assertEqual(mocked.call_args.args[2],integrated_package(APP))
    def test_gui_only_source_is_mandatory(self):
        import tkinter as tk
        from nt4iso.gui import Application
        root=tk.Tk();root.withdraw();ui=None
        try:
            ui=Application(root,APP,dict(source='C:/original media.iso'));command=ui.command()
            self.assertNotIn('patch',ui.values);self.assertNotIn('--patch',command)
            self.assertTrue(ui.values['work'].get());self.assertTrue(ui.values['output'].get());self.assertFalse(Path(ui.values['work'].get()).exists())
        finally:
            if ui:root.after_cancel(ui.timer)
            root.destroy()

if __name__=='__main__':unittest.main()
