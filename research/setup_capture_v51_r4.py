"""Functional-only startup: explicit argv, bounded RAM readiness, passive diagnostics."""
from v51_common import *
import RF_matrix_v45 as original
import inspect,ast,ctypes as C
from ctypes import wintypes as W

def private_windows(desktop,pid):
    user=C.WinDLL('user32',use_last_error=True);rows=[]
    callback_type=C.WINFUNCTYPE(W.BOOL,W.HWND,W.LPARAM)
    user.GetWindowThreadProcessId.argtypes=[W.HWND,C.POINTER(W.DWORD)];user.GetWindowTextW.argtypes=[W.HWND,W.LPWSTR,C.c_int]
    user.GetClassNameW.argtypes=[W.HWND,W.LPWSTR,C.c_int]
    @callback_type
    def callback(window,parameter):
        current=W.DWORD();user.GetWindowThreadProcessId(window,C.byref(current))
        if current.value==pid:
            title=C.create_unicode_buffer(512);kind=C.create_unicode_buffer(128)
            user.GetWindowTextW(window,title,512);user.GetClassNameW(window,kind,128)
            rows.append(dict(title=title.value,kind=kind.value))
        return len(rows)<32
    user.EnumDesktopWindows.argtypes=[W.HANDLE,callback_type,W.LPARAM];user.EnumDesktopWindows.restype=W.BOOL
    ok=user.EnumDesktopWindows(desktop,callback,0)
    return dict(queried_owned_private_desktop=True,PID=pid,ok=bool(ok),windows=rows,
                desktop_not_activated=True,GUI_input_or_screenshots=False)

def setup(exe,folder,vm):
    assert os.environ.get('NT4_V51_QUIET_CAPTURE')!='1','Use the separately qualified quiet timing launcher for timing cohorts'
    inherited=original.setup(exe,folder,vm);scope=dict(inherited.__globals__)
    scope['ROMPATH']=PREV/'directdraw-s3-386-r1/vm/roms';scope['private_windows']=private_windows
    original_source=inspect.getsource(original.cpu.p.helper.main);tree=ast.parse(original_source)
    edits=dict(exe=0,args=0,cpu=0,readiness=0)
    class Bind(ast.NodeTransformer):
        def visit_Assign(self,node):
            node=self.generic_visit(node)
            if len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
                name=node.targets[0].id
                if name=='exe':edits['exe']+=1;node.value=ast.Name(id='PRIVATE_EXE',ctx=ast.Load())
                elif name=='args':
                    edits['args']+=1
                    node.value=ast.parse("[str(exe),'-P',str(vm),'-L',str(out/'86box.log'),'-R',str(ROMPATH)]",mode='eval').body
                elif name=='result'and isinstance(node.value,ast.Call)and isinstance(node.value.func,ast.Name)and node.value.func.id=='summarize':
                    edits['cpu']+=1
                    return [node,*ast.parse("result['effective_cpu_model']=read_effective_cpu(info.hProcess,exe)").body]
            return node
        def visit_Assert(self,node):
            if isinstance(node.msg,ast.Tuple)and node.msg.elts and isinstance(node.msg.elts[0],ast.Constant)and node.msg.elts[0].value=='No unique guest RAM allocation':
                edits['readiness']+=1
                before=ast.parse("""if not candidates:
    details=dict(seconds=(round+1)*10,arguments=args,
        effective_cpu=read_effective_cpu(info.hProcess,exe),
        committed_large_regions=[dict(base=region.BaseAddress,size=region.RegionSize,protect=region.Protect,type=region.Type)for region in probe.regions(info.hProcess)if region.RegionSize>=1<<20],
        private_GUI=private_windows(desktop,info.dwProcessId))
    (out/('startup-not-ready-'+str((round+1)*10)+'.json')).write_text(json.dumps(details,indent=2)+'\\n')
    print('Owned emulator RAM not ready at', (round+1)*10,'seconds; no RAM read or guest pass claimed',flush=True)
    if (round+1)*10<180:continue
""").body
                return before+[node]
            return node
    tree=Bind().visit(tree);ast.fix_missing_locations(tree)
    assert edits==dict(exe=1,args=1,cpu=2,readiness=1),edits
    text=ast.unparse(tree)+'\n';put(folder/'functional-capture-runner.py',text.encode())
    put(folder/'functional-capture-binding.json',(json.dumps(dict(source_path=original.cpu.p.helper.__file__,
        original_source_sha256=hashlib.sha256(original_source.encode()).hexdigest(),generated_sha256=hashlib.sha256(text.encode()).hexdigest(),
        explicit_ROM_path=str(scope['ROMPATH']),EXE_sha256=sha(exe),
        exact_32MiB_region_rule_unchanged=True,empty_candidates_deferred_at_most_180_seconds=True,
        ambiguous_candidates_still_rejected=True,read_only_owned_process_diagnostics=True),indent=2)+'\n').encode())
    exec(compile(tree,'<v51 explicit functional capture>','exec'),scope);return scope['main']
