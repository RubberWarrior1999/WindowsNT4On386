from v55_common import *
from build_guest_v55 import build

def main():
    source=(ROOT/'branch_routes_v55.c').read_text();source=source.replace('V55BR.BIN','V55BL.BIN')
    old=' begin55(9);J[5]=GetTickCount();Sleep(3000);'
    assert source.count(old)==1
    source=source.replace(old,' begin55(12);J[12]=GetTickCount();Sleep(15000);J[13]=GetTickCount();end55();J[14]=600000;\n begin55(9);J[5]=GetTickCount();Sleep(600000);')
    path=ROOT/'steady_routes_v55.c';put(path,source.encode());record=build(path,OUT/'steady-route-lab-r1');emit('steady-route-build.json',record)
    protocol=read(OUT/'branch-route-predeclared-r6.json');protocol.update(revision=7,source_sha256=sha(path),
        target_sha256=sha(OUT/'active-route-targets-r8.json'),journal='V55BL.BIN',
        phases={'0':'boot/untagged','12':'15000ms settling interval','9':'600000ms sustained idle','10':'100 own-operand CAS then3000ms idle','99':'final flush'},
        purpose='Distinguish boot from sustained idle entry rates; measure actual private CAS fast/complete selection newly resolved',
        host_waits_not_blocked_while_guest_sleeps=True,no_reminder_or_automation_created=True,
        no_new_candidate_or_API_timing_campaign=True,deadline_UTC=read(OUT/'session.json')['deadline_UTC'])
    emit('steady-route-predeclared.json',protocol)
    print('Steady-route measurement prepared:15s settle,10min idle, newly resolved fast/complete CAS probes; original deadline preserved',flush=True)

if __name__=='__main__':main()
