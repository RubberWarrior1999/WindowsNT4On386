from v51_common import *
path=ROOT/'run_functional_phase2_v51.py';text=path.read_text()
put(OUT/'methods/run_functional_phase2_v51-syntax-negative.py',text.encode())
before=sha(path);old='486_game_result_cannot_certify_386_compatibility=True';new='game_486_result_cannot_certify_386_compatibility=True'
assert text.count(old)==1;text=text.replace(old,new);compile(text,str(path),'exec');path.write_text(text)
emit('phase2-prelaunch-syntax-negative.json',dict(previous_source_sha256=before,new_source_sha256=sha(path),
    reason='Keyword identifier began with a digit; parser rejected before any test or output was created',
    previous_source_retained='methods/run_functional_phase2_v51-syntax-negative.py',no_guest_started_by_failed_attempt=True))
print('Phase 2 syntax corrected and compiled; rejected prelaunch source retained',flush=True)
