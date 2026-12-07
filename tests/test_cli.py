import pytest

from qerckhoff import __version__
from qerckhoff.cli import main


def test_version_flag_prints_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert f"qerckhoff {__version__}" in capsys.readouterr().out


def test_no_arguments_shows_help(capsys):
    assert main([]) == 0
    assert "usage" in capsys.readouterr().out.lower()