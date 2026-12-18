"""Add the observed nonresident-page limitation without replacing old publications."""
from publish_layers_v38 import ROOT,SHARED,put
from cache_cas_v35 import STORE,atomic_json
import json
def main():
    text='''# Páginas no residentes / Nonresident watched spans

El estado de un evento de control no depende de que sea legible el span vigilado. Registre el PC/bytes de la rama o escritor y, por separado, `before_readable` / `after_readable`. Use bytes nulos para una lectura imposible; nunca ceros inventados. Un observador pasivo no debe provocar un fallo de página del invitado para obtener los bytes.

If initial loaded bytes are unavailable, retain a pending/unreadable layer. A later observed snapshot immediately before target mutation may establish loaded bytes, but must be labeled with that actual phase, not retroactively called an entry-time snapshot. Construct a complete Layers model only when real loaded bytes are available. Unknown writers, faulted or missing snapshots remain certification blockers.

Regression recipe: use an independent ROM with a resident executable selector and a deliberately unreadable watched address. Check that compatible/native control events still appear, their spans are explicitly null, no guest page fault is injected, and readable-span transitions and effective counters remain correct. Qualify the exact executable for each project; this methodology transfers no ROM verdict, frequency or certificate.
'''
    put(SHARED/'NONRESIDENT.md',text.encode());publication=json.loads((SHARED/'publication.json').read_text())
    for project in publication['projects']:put(ROOT.parent/project['project']/'image-layers-v1/NONRESIDENT.md',text.encode())
    artifact=STORE.publish(text.encode());atomic_json(ROOT/'superopt-v38/nonresident-methodology.json',dict(artifact=artifact,projects=len(publication['projects']),certificates_transferred=False,initial_revision_trace_retained=True))
    print('Nonresident methodology published additively',len(publication['projects']),flush=True)
if __name__=='__main__':main()
