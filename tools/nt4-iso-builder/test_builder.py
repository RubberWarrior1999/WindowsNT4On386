"""Meaningful corruption, isolation, source identity and real GUI controls."""
from pathlib import Path
import copy,json,struct,tempfile,unittest,zipfile,zlib,shutil
from types import SimpleNamespace
from unittest.mock import patch
from nt4iso.engine import Builder,BLOCK,sha,digest,inspect_iso,package_manifest,decode,paths

from nt4iso.synthetic import image,fixture

class BuilderTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        storage=patch('nt4iso.engine.shutil.disk_usage',return_value=SimpleNamespace(total=200*2**30,used=100*2**30,free=100*2**30))
        storage.start();self.addCleanup(storage.stop)
    def builder(self,mutate=None):
        self.source,self.target,self.package,self.profile=fixture(self.root,mutate)
        return Builder(self.root,self.source,self.package,self.root/'work',self.root/'out.iso',log=lambda x:None,profile=self.profile)
    def test_exact_reconstruction(self):
        b=self.builder();result=b.run()
        self.assertEqual((self.root/'out.iso').read_bytes(),self.target.read_bytes());self.assertEqual(result['status'],'complete')
        self.assertFalse(result['guest_boot_tested']);self.assertTrue(result['source_unchanged']);self.assertFalse((self.root/'out.iso.partial').exists())
    def test_wrong_source_rejected_before_workspace(self):
        s,t,p,profile=fixture(self.root);s.write_bytes(bytes(s.stat().st_size))
        with self.assertRaisesRegex(ValueError,'SHA-256'):Builder(self.root,s,p,self.root/'work',self.root/'out.iso',profile=profile)
        self.assertFalse((self.root/'work').exists())
    def test_unicode_output_and_sidecar(self):
        b=self.builder();b.output=self.root/'salida con acéntos.iso';b.run()
        sidecar=Path(str(b.output)+'.sha256').read_text(encoding='utf8')
        self.assertIn(b.output.name,sidecar);self.assertEqual(digest(b.output),b.profile['target']['sha256'])
    def test_concurrent_output_is_preserved(self):
        b=self.builder()
        def concurrent(message):
            if message.startswith('Creando'):b.output.write_bytes(b'OTHER-WRITER')
        b.log=concurrent
        with self.assertRaises(FileExistsError):b.run()
        self.assertEqual(b.output.read_bytes(),b'OTHER-WRITER');self.assertTrue(Path(str(b.output)+'.partial').exists())
    def test_package_corruption_rejected(self):
        s,t,p,profile=fixture(self.root);raw=bytearray(p.read_bytes());raw[-5]^=1;p.write_bytes(raw)
        with self.assertRaisesRegex(ValueError,'SHA-256'):package_manifest(p,profile)
    def test_overlapping_blocks_rejected(self):
        with self.assertRaisesRegex(ValueError,'Bloque fuera'):self.builder(lambda m,d:m['blocks'].append(copy.deepcopy(m['blocks'][0])))
    def test_delta_range_rejected(self):
        with self.assertRaisesRegex(ValueError,'Hueco'):self.builder(lambda m,d:m['blocks'][0].update(packed_offset=1))
    def test_inflation_bounded(self):
        data=b'X'*(BLOCK*4);packed=zlib.compress(data)
        with self.assertRaisesRegex(ValueError,'comprimido'):decode(packed,dict(bytes=BLOCK,xor_sha256=sha(data)))
    def test_final_mismatch_keeps_partial(self):
        b=self.builder();b.profile['target']=dict(b.profile['target'],sha256='0'*64)
        with self.assertRaisesRegex(ValueError,'referencia'):b.run()
        self.assertFalse((self.root/'out.iso').exists());self.assertTrue((self.root/'out.iso.partial').exists())
        self.assertEqual(json.loads((self.root/'work/BUILD-STATE.json').read_text())['status'],'failed')
    def test_existing_output_not_overwritten(self):
        s,t,p,profile=fixture(self.root);out=self.root/'out.iso';out.write_bytes(b'KEEP')
        with self.assertRaisesRegex(ValueError,'Ya existe'):paths(s,p,self.root/'work',out)
        self.assertEqual(out.read_bytes(),b'KEEP')
    def test_output_inside_work_rejected(self):
        s,t,p,profile=fixture(self.root)
        with self.assertRaises(ValueError):paths(s,p,self.root/'work',self.root/'work/out.iso')
    def test_disk_reserve_rejects_preflight(self):
        with patch('nt4iso.engine.shutil.disk_usage',return_value=type('Usage',(),dict(free=2**30))()):
            with self.assertRaisesRegex(ValueError,'Espacio insuficiente'):self.builder()
        self.assertFalse((self.root/'work').exists())
    def test_boot_corruption_rejected(self):
        p=self.root/'bad.iso';raw=bytearray(image());raw[20*2048+30]=0;p.write_bytes(raw)
        with self.assertRaisesRegex(ValueError,'catálogo'):inspect_iso(p)

class GuiTests(unittest.TestCase):
    def test_native_window_fields_and_worker_command(self):
        import tkinter as tk
        from nt4iso.gui import Application
        root=tk.Tk();root.withdraw()
        try:
            app=Application(root,Path(__file__).parent,dict(source='C:/my media/original.iso',patch='C:/assets/patch.nt4patch',work='C:/new work',output='C:/new output.iso'))
            root.update();cmd=app.command();self.assertIn('C:/my media/original.iso',cmd);self.assertEqual(set(app.values),{'source','work','output'});self.assertNotIn('--patch',cmd)
            app.action='build';app.running=True;app.events.put('ISO write: 50%\n');app.events.put(('done',0));app.pump()
            self.assertFalse(app.running);self.assertEqual(app.status.cget('text'),'ISO creada y verificada')
            # Cancel both queued pumps before destroying this hidden test window.
        finally:root.destroy()

if __name__=='__main__':unittest.main()
