"""Regression checks for windowed EXE dispatch and machine-readable reports."""
from pathlib import Path
import json,subprocess,sys,tempfile,unittest
from unittest.mock import patch
APP=Path(__file__).resolve().parent

class StandaloneTests(unittest.TestCase):
    def invoke(self,args):
        return subprocess.run([sys.executable,'-B','-X','utf8',str(APP/'build_iso.py'),*args],capture_output=True,text=True,encoding='utf8',creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    def test_catalog_report(self):
        with tempfile.TemporaryDirectory()as t:
            p=Path(t)/'report.json';r=self.invoke(['--list-profiles','--report',str(p)])
            self.assertEqual(r.returncode,0);self.assertEqual(len(json.loads(p.read_text(encoding='utf8'))),4)
    def test_pending_edition_error_report(self):
        with tempfile.TemporaryDirectory()as t:
            p=Path(t)/'report.json';r=self.invoke(['--edition','enterprise','--verify','missing.iso','--report',str(p)])
            self.assertEqual(r.returncode,1);self.assertFalse(json.loads(p.read_text(encoding='utf8'))['success'])
    def test_existing_report_is_preserved(self):
        with tempfile.TemporaryDirectory()as t:
            p=Path(t)/'report.json';p.write_text('KEEP',encoding='utf8');r=self.invoke(['--list-profiles','--report',str(p)])
            self.assertEqual(r.returncode,1);self.assertEqual(p.read_text(encoding='utf8'),'KEEP')
    def test_frozen_worker_uses_shared_engine_without_python_process(self):
        import tkinter as tk
        import nt4iso.gui as gui
        root=tk.Tk();root.withdraw();ui=None
        try:
            ui=gui.Application(root,APP)
            with patch.object(gui.sys,'frozen',True,create=True),patch.object(gui.subprocess,'Popen')as popen:
                self.assertEqual(ui.prefix(),[ui.executable()])
                ui.action='verify';ui.running=True;ui.worker(ui.prefix()+['--list-profiles']);ui.pump()
                popen.assert_not_called();self.assertFalse(ui.running);self.assertEqual(ui.status.cget('text'),'ISO verificada')
        finally:
            if ui:root.after_cancel(ui.timer)
            root.destroy()

if __name__=='__main__':unittest.main()
