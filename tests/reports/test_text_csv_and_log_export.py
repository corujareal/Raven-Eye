from raveneye.cli.log_viewer import export_category
import json

def test_log_export(tmp_path):
    p=tmp_path/'log.jsonl'; p.write_text(json.dumps({'category':'local','x':1})+'\n'+json.dumps({'category':'crawler','x':2})+'\n')
    out=tmp_path/'o.jsonl'; export_category(p,'local',out); assert 'local' in out.read_text() and 'crawler' not in out.read_text()
