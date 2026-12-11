"""Test the health check with a synthetic, isolated project directory."""
import runpy
import shutil
import sqlite3
from pathlib import Path
from unittest.mock import Mock


def test_disk_checks_follow_script_location(tmp_path, monkeypatch, capsys):
    project = tmp_path / "demo project"
    project.mkdir()
    project_script = Path(__file__).resolve().parents[1] / "health_check.py"
    script = project / project_script.name
    shutil.copyfile(project_script, script)
    (project / "playbooks").mkdir()
    (project / "playbooks" / "one.md").write_text("Fictional playbook", encoding="utf-8")
    (project / "cyberguard.audit.log").write_text("fictional record\n", encoding="utf-8")
    with sqlite3.connect(project / "cyberguard.db") as db:
        db.executescript(
            "CREATE TABLE events(id); INSERT INTO events VALUES(1);"
            "CREATE TABLE incidents(id); CREATE TABLE playbooks(id);"
        )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("urllib.request.urlopen", Mock(side_effect=OSError("offline")))
    monkeypatch.setitem(__import__("sys").modules, "elasticsearch", None)
    runpy.run_path(str(script), run_name="__main__")
    report = capsys.readouterr().out
    assert "events=1, incidents=0, playbooks=0" in report
    assert "1 markdown files on disk" in report
    assert "1 entries" in report
