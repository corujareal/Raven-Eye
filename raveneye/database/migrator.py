from __future__ import annotations
import sqlite3
from raveneye.database.local_storage import connect_private, prepare_sqlite_path
from pathlib import Path
class MigrationError(RuntimeError): pass
def migrate(path:str,migrations_dir:str|None=None)->int:
    db_path=Path(path); mdir=Path(migrations_dir) if migrations_dir else Path(__file__).with_name('migrations'); files=sorted(mdir.glob('*.sql')); conn=connect_private(db_path)
    try:
        conn.execute('CREATE TABLE IF NOT EXISTS schema_migrations(version TEXT PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)'); applied={r[0] for r in conn.execute('SELECT version FROM schema_migrations')}; count=0
        for f in files:
            version=f.name.split('_',1)[0]
            if version in applied: continue
            try:
                with conn:
                    conn.executescript(f.read_text(encoding='utf-8')); conn.execute('INSERT INTO schema_migrations(version) VALUES (?)',(version,))
            except sqlite3.Error as exc: raise MigrationError('SQLite migration failed; inspect the local migration privately.') from None
            count+=1
        return count
    finally: conn.close()
