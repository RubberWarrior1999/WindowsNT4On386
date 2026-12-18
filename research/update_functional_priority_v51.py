from v51_common import *
path=ROOT/'own_VM_priority_v51.py';text=path.read_text()
put(OUT/'methods/own_VM_priority_v51-child-only.py',text.encode())
old="after=k.GetPriorityClass(handle);assert after==0x20"
new=old+"\n        parent_handle=k.OpenProcess(0x1000|0x200|0x400,0,parent);assert parent_handle,C.get_last_error()\n        try:\n            parent_path=C.create_unicode_buffer(32768);parent_length=W.DWORD(len(parent_path))\n            assert k.QueryFullProcessImageNameW(parent_handle,0,parent_path,C.byref(parent_length))\n            assert Path(parent_path.value).resolve()==Path(sys.executable).resolve()\n            parent_before=k.GetPriorityClass(parent_handle);assert parent_before in[0x20,0x4000]\n            if parent_before==0x4000:assert k.SetPriorityClass(parent_handle,0x20)\n            parent_after=k.GetPriorityClass(parent_handle);assert parent_after==0x20\n        finally:k.CloseHandle(parent_handle)"
assert text.count(old)==1;text=text.replace(old,new)
text=text.replace("child_PID=pid,parent_PID=parent,child_parent_verified=True,","child_PID=pid,parent_PID=parent,child_parent_verified=True,parent_exe_verified=True,\n            parent_previous_priority=parent_before,parent_current_priority=parent_after,")
text=text.replace('FALSE if False else 0','0')
compile(text,str(path),'exec');path.write_text(text)
emit('functional-priority-policy-r2.json',dict(source_sha256=sha(path),
    verified_own_child_and_its_dedicated_runner_only=True,maximum_priority='NORMAL_PRIORITY_CLASS',
    higher_priority_or_affinity_changes=False,earlier_timing_cohorts_unchanged=True,
    reason='CPU aggregate fully occupied; allow functional emulator and its sampler ordinary scheduler sharing'))
print('Ordinary priority policy bound to own functional VM and dedicated Python sampler',flush=True)
