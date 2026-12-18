"""Edition isolation: pending media must never fall back to Workstation."""
from pathlib import Path
import json,shutil,subprocess,sys,tempfile,unittest
from nt4iso.engine import editions,load_profile,Builder
APP=Path(__file__).resolve().parent

class EditionTests(unittest.TestCase):
    def test_catalog_has_four_distinct_editions(self):
        rows=editions(APP);self.assertEqual({r['id']for r in rows},{'workstation','server','enterprise','terminal-server'})
        self.assertEqual([r['id']for r in rows if r['state']=='image-build-verified'],['workstation'])
    def test_pending_editions_block_before_input_access(self):
        with tempfile.TemporaryDirectory()as tmp:
            root=Path(tmp)
            for edition in ['server','enterprise','terminal-server']:
                with self.subTest(edition=edition),self.assertRaisesRegex(ValueError,'pendiente de medios y validación'):
                    Builder(APP,root/'missing.iso',root/'missing.nt4patch',root/'work',root/'out.iso',edition=edition)
                self.assertEqual(list(root.iterdir()),[])
    def test_cli_blocks_all_pending_editions(self):
        with tempfile.TemporaryDirectory()as tmp:
            root=Path(tmp)
            for edition in ['server','enterprise','terminal-server']:
                with self.subTest(edition=edition):
                    command=[sys.executable,'-B','-X','utf8',str(APP/'build_iso.py'),'--edition',edition,'--source',str(root/'missing.iso'),'--patch',str(root/'missing.nt4patch'),'--work',str(root/'work'),'--output',str(root/'out.iso')]
                    run=subprocess.run(command,capture_output=True,text=True,encoding='utf8',creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
                    self.assertEqual(run.returncode,1);self.assertIn('pendiente de medios y validación',run.stderr);self.assertEqual(list(root.iterdir()),[])
    def test_unknown_edition_cannot_select_arbitrary_profile(self):
        with self.assertRaisesRegex(ValueError,'Edición no reconocida'):load_profile(APP,'../../nt4-v25')
    def test_enterprise_cannot_alias_workstation_profile(self):
        with tempfile.TemporaryDirectory()as tmp:
            root=Path(tmp);shutil.copytree(APP/'profiles',root/'profiles');p=root/'profiles/editions.json'
            catalog=json.loads(p.read_text(encoding='utf8'))
            row=next(r for r in catalog['editions']if r['id']=='enterprise');row.update(state='image-build-verified',profile='nt4-v25')
            p.write_text(json.dumps(catalog),encoding='utf8')
            with self.assertRaisesRegex(ValueError,'no corresponde'):load_profile(root,'enterprise')
    def test_selector_disables_unqualified_editions(self):
        import tkinter as tk
        from nt4iso.gui import Application
        root=tk.Tk();root.withdraw();app=None
        try:
            app=Application(root,APP,dict(source='original.iso',patch='patch.nt4patch',work='work',output='out.iso'))
            root.update()
            for row in app.editions:
                with self.subTest(edition=row['id']):
                    app.edition.set(row['display_name']);app.selected()
                    if row['id']=='workstation':
                        self.assertEqual(str(app.button.cget('state')),'normal');self.assertIn('--edition',app.command())
                    else:
                        self.assertEqual(str(app.button.cget('state')),'disabled');self.assertEqual(str(app.verify_button.cget('state')),'disabled')
                        with self.assertRaisesRegex(ValueError,'pendiente'):app.command()
            self.assertEqual(str(app.selector.cget('state')),'readonly')
        finally:
            if app:root.after_cancel(app.timer)
            root.destroy()

if __name__=='__main__':unittest.main()
