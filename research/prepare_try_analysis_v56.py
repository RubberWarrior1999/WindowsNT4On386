from v56_common import *

def main():
    prior=read(OUT/'sync-profile-binding-r2.json')
    emit('Try-profile-binding.json',dict(protocol_sha256=sha(OUT/'Try-profile-predeclared.json'),targets_sha256=sha(OUT/'Try-profile-targets.json'),
        observer_sha256=prior['observer_sha256'],qualified_observer_binding_sha256=sha(OUT/'sync-profile-binding-r2.json'),
        lab='Try-assist-lab-r1',journal='V56TRY.BIN',accepted_observer_qualification_reused_not_replayed=True))
    print('Try analyzer binding sealed; original observer qualification reused',flush=True)

if __name__=='__main__':main()
