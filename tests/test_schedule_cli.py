from argparse import Namespace

import focusguard.cli as cli


def test_schedule_add_and_list_commands(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "require_root", lambda: None)
    monkeypatch.setattr(cli, "SCHEDULES", tmp_path / "schedules.json")
    assert cli.command_schedule_add(Namespace(
        name="study", days="mon,wed", start="08:00", duration=45
    )) == 0
    assert cli.command_schedule_list(Namespace()) == 0
    output = capsys.readouterr().out
    assert "Added schedule study" in output
    assert "study: mon,wed 08:00 for 45m" in output


def test_schedule_remove_command(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "require_root", lambda: None)
    monkeypatch.setattr(cli, "SCHEDULES", tmp_path / "schedules.json")
    cli.SCHEDULES.write_text('[{"name":"study","days":[0],"start":"08:00","duration_minutes":45,"enabled":true}]')
    assert cli.command_schedule_remove(Namespace(name="study")) == 0
    assert "Removed schedule study" in capsys.readouterr().out
