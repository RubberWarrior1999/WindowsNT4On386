"""WindowsNT4On386 GUI/CLI entry point, Python 3.11+ standard library only."""
from pathlib import Path
import sys
from nt4iso.cli import execute
APP=Path(__file__).resolve().parent
def main(argv=None):
    return execute(APP,argv)
if __name__=='__main__':
    try:sys.exit(main())
    except Exception as e:
        if sys.stderr is not None:print('ERROR: '+str(e),file=sys.stderr)
        elif len(sys.argv)==1 or '--gui'in sys.argv:
            from tkinter import messagebox
            messagebox.showerror('WindowsNT4On386',str(e))
        sys.exit(1)
