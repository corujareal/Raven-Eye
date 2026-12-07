"""Persistence regression retained after modular scanner pipeline retirement."""
from raveneye.database.repository import ScanRepository


def test_repository_persists_findings(tmp_path):
    p=tmp_path/'scan.db'; repo=ScanRepository(p)
    sid=repo.save_scan('https://example.test',[{'name':'CSP missing','severity':'MEDIUM','confidence':'HIGH','url':'https://example.test','evidence':'x'*700,'remediation':'Set CSP'}],4.0)
    import sqlite3
    with sqlite3.connect(p) as db:
        row=db.execute('select scan_id,name,evidence from findings where scan_id=?',(sid,)).fetchone()
    assert row[0]==sid and row[1]=='CSP missing' and len(row[2])==500
