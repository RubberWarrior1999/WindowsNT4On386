"""Shared command dispatcher for source, the standalone EXE and GUI workers."""
from pathlib import Path
import argparse,json,sys
from .engine import Builder,editions,verify,integrated_package,default_destinations

def console(message):
    if sys.stdout is not None:print(message,flush=True)

def report(path,result):
    if path:
        with Path(path).open('x',encoding='utf8',newline='\n')as f:json.dump(result,f,indent=2,ensure_ascii=False);f.write('\n')

def execute(app,argv=None,emit=console):
    if sys.version_info<(3,11):raise ValueError('Se necesita Python 3.11 o posterior')
    argv=list(sys.argv[1:]if argv is None else argv)
    p=argparse.ArgumentParser(description='WindowsNT4On386 ISO Builder')
    p.add_argument('--gui',action='store_true');p.add_argument('--source');p.add_argument('--patch');p.add_argument('--work');p.add_argument('--output')
    p.add_argument('--verify',metavar='ISO');p.add_argument('--list-profiles',action='store_true')
    p.add_argument('--edition',choices=['workstation','server','enterprise','terminal-server'],default='workstation')
    p.add_argument('--report',metavar='JSON',help='Guardar el resultado en un archivo JSON nuevo')
    p.add_argument('--self-test-report',help=argparse.SUPPRESS)
    a=p.parse_args(argv)
    destination=a.self_test_report or a.report
    if destination:
        path=Path(destination)
        if path.exists()or not path.parent.is_dir():raise ValueError('El informe debe ser un archivo nuevo en una carpeta existente')
    try:
        if a.self_test_report:
            from .selftest import run
            result=run(app)
        elif a.list_profiles:result=editions(app)
        elif a.verify:result=verify(app,a.verify,a.edition)
        elif a.gui or not argv:
            from .gui import start
            start(app,vars(a));return 0
        else:
            if not a.source:raise ValueError('Selecciona la ISO original o usa --source ISO')
            package=a.patch or integrated_package(app,a.edition)
            if not a.work or not a.output:
                work,output=default_destinations();a.work=a.work or work;a.output=a.output or output
            result=Builder(app,a.source,package,a.work,a.output,edition=a.edition,log=emit).run()
        report(destination,result);emit(json.dumps(result,ensure_ascii=False));return 0
    except Exception as e:
        report(destination,dict(success=False,error=str(e)));raise
