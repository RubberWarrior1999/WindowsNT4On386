"""Offline standalone-runtime probe using only generated, non-Windows data."""
from pathlib import Path
import json,shutil,sys,tempfile,time
from types import SimpleNamespace
from unittest.mock import patch
from .engine import Builder,editions,load_profile,integrated_package,package_manifest
from .synthetic import fixture

def run(app):
    resource=integrated_package(app);embedded=package_manifest(resource,load_profile(app))
    assert embedded['format']=='nt4on386-iso-xor-v2'
    with tempfile.TemporaryDirectory(prefix='nt4-iso-runtime-')as temp:
        root=Path(temp);source,target,package,profile=fixture(root)
        # CI tests write a 1 MiB fixture. Production guard remains unchanged.
        with patch('nt4iso.engine.shutil.disk_usage',return_value=SimpleNamespace(total=200*2**30,used=100*2**30,free=100*2**30)):
            builder=Builder(app,source,package,root/'work',root/'out.iso',log=lambda m:None,profile=profile)
            state=builder.run()
        assert (root/'out.iso').read_bytes()==target.read_bytes()and state['status']=='complete'
        blocked=[]
        for row in editions(app):
            if row['id']=='workstation':continue
            try:load_profile(app,row['id'])
            except ValueError:blocked.append(row['id'])
            else:raise AssertionError('Unqualified edition was admitted')
    import tkinter as tk
    from .gui import Application
    window=tk.Tk();window.withdraw();ui=None
    try:
        ui=Application(window,app);window.update()
        for row in ui.editions:
            ui.edition.set(row['display_name']);ui.selected()
            if row['id']!='workstation':assert str(ui.button.cget('state'))=='disabled'
        ui.edition.set(next(r['display_name']for r in ui.editions if r['id']=='workstation'));ui.selected()
        ui.launch(ui.prefix()+['--list-profiles'],'verify')
        deadline=time.monotonic()+30
        while ui.running and time.monotonic()<deadline:window.update();time.sleep(.02)
        assert not ui.running and ui.status.cget('text')=='ISO verificada','Embedded GUI worker failed'
        assert 'enterprise'in ui.log.get('1.0','end')
    finally:
        if ui:window.after_cancel(ui.timer)
        window.destroy()
    return dict(success=True,frozen=bool(getattr(sys,'frozen',False)),python_version=sys.version.split()[0],external_python_on_PATH=shutil.which('python')is not None,patch_integrated=True,integrated_package_sha256=load_profile(app)['package']['sha256'],patch_format=embedded['format'],synthetic_image_exact=True,synthetic_bytes=2**20,synthetic_disk_budget_mocked=True,production_disk_guard_unchanged=True,Tkinter_window_passed=True,GUI_worker_dispatch_passed=True,pending_editions_blocked=blocked,Windows_ISO_included=False,guest_boot_tested=False)
