"""Transactional jobs with durable result outbox and restart-safe identities."""
import sqlite3,json,time
from pathlib import Path
from contracts import digest
class Queue:
    def __init__(self,root):
        self.root=Path(root);self.root.mkdir(parents=True,exist_ok=True)
        self.db=sqlite3.connect(self.root/'queue.sqlite',timeout=30);self.db.row_factory=sqlite3.Row
        self.db.executescript('PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,stage TEXT,window TEXT,payload TEXT,priority REAL,state TEXT,created REAL,started REAL,finished REAL,result TEXT,lease TEXT); CREATE TABLE IF NOT EXISTS windows(id TEXT PRIMARY KEY,payload TEXT,prepared INTEGER DEFAULT 0); CREATE TABLE IF NOT EXISTS candidates(id TEXT PRIMARY KEY,window TEXT,payload TEXT,proof TEXT); CREATE TABLE IF NOT EXISTS events(time REAL,kind TEXT,payload TEXT);')
    def add(self,stage,window,payload,priority=0,key=None):
        key=key or digest([stage,window,payload]);self.db.execute('INSERT OR IGNORE INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?)',(key,stage,window,json.dumps(payload),priority,'PENDING',time.time(),None,None,None,None));return key
    def ready(self,stage):
        # Age prevents a permanently starved low-priority family/window.
        return self.db.execute("SELECT * FROM jobs WHERE stage=? AND state='PENDING' ORDER BY priority+(.02*(?-created)) DESC,id LIMIT 1",(stage,time.time())).fetchone()
    def claim(self,key,lease):self.db.execute("UPDATE jobs SET state='RUNNING',started=?,lease=? WHERE id=? AND state='PENDING'",(time.time(),lease,key));self.db.commit()
    def counts(self):
        result={s:dict(PENDING=0,RUNNING=0,DONE=0,ERROR=0) for s in ['search','smt','benchmark']}
        for stage,state,n in self.db.execute('SELECT stage,state,count(*) FROM jobs GROUP BY stage,state'):result[stage][state]=n
        return result
    def event(self,kind,value):self.db.execute('INSERT INTO events VALUES(?,?,?)',(time.time(),kind,json.dumps(value)))
    def commit(self):self.db.commit()
    def close(self):self.db.commit();self.db.execute('PRAGMA wal_checkpoint(TRUNCATE)');self.db.close()
