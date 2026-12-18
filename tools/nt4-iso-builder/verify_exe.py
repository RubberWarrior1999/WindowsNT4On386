"""Run the frozen application with no Python on PATH and an isolated cwd."""
from pathlib import Path
import argparse,json,os,shutil,subprocess,tempfile

def verify(exe,report_path):
    exe=Path(exe).resolve();report_path=Path(report_path).resolve()
    env=os.environ.copy();system=env.get('SystemRoot',r'C:\Windows')
    env['PATH']=str(Path(system)/'System32')+';'+system
    env.pop('PYTHONHOME',None);env.pop('PYTHONPATH',None);env['PYTHONNOUSERSITE']='1'
    with tempfile.TemporaryDirectory(prefix='nt4-standalone-check-')as t:
        root=Path(t);isolated=root/'WindowsNT4On386.exe';shutil.copyfile(exe,isolated)
        proof=root/'runtime.json'
        run=subprocess.run([str(isolated),'--self-test-report',str(proof)],cwd=root,env=env,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0),timeout=120)
        if not proof.exists():raise RuntimeError('The frozen application did not write its runtime report (exit '+str(run.returncode)+')')
        result=json.loads(proof.read_text(encoding='utf8'))
        if run.returncode or not result.get('success'):raise RuntimeError('Frozen self-test failed: '+json.dumps(result))
        assert result['frozen']and not result['external_python_on_PATH']
        assert result['synthetic_image_exact']and result['Tkinter_window_passed']and result['GUI_worker_dispatch_passed']
        assert result['patch_integrated']and result['patch_format']=='nt4on386-iso-xor-v2'
        result.update(isolated_directory=True,Python_removed_from_PATH=True,exe_exit_code=run.returncode)
    with report_path.open('x',encoding='utf8',newline='\n')as f:json.dump(result,f,indent=2);f.write('\n')
    return result
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('exe');p.add_argument('report');a=p.parse_args();print(json.dumps(verify(a.exe,a.report)))
