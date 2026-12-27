"""Reading .qerckhoff.toml."""

import pytest

from qerckhoff.config import Config, ConfigError, find_config, load_config


def write(folder, text):
    path = folder / ".qerckhoff.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_empty_file_gives_default_settings(tmp_path):
    assert load_config(write(tmp_path, "")) == Config()


def test_all_settings_are_read(tmp_path):
    path = write(
        tmp_path,
        '[scan]\nexclude = ["lab", "corpus/c"]\ndisable = ["qk005"]\n\n'
        '[scan.per-file-ignores]\n"src/x.py" = ["QK008"]\n',
    )
    config = load_config(path)
    assert config.exclude == ("lab", "corpus/c")
    assert config.disable == frozenset({"QK005"})
    assert config.per_file == (("src/x.py", frozenset({"QK008"})),)


def test_ignored_rules_combines_disable_and_per_file():
    config = Config(
        disable=frozenset({"QK005"}),
        per_file=(("src/x.py", frozenset({"QK008"})),),
    )
    assert config.ignored_rules("src/x.py") == {"QK005", "QK008"}
    assert config.ignored_rules("other.py") == {"QK005"}


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[scan\n", "not valid TOML"),
        ("[scan]\nexclud = []\n", "unknown setting"),
        ('[scan]\ndisable = ["QK1"]\n', "not a rule id"),
        ('[scan]\nexclude = "lab"\n', "list of strings"),
        ("[scan]\nexclude = [1]\n", "list of strings"),
        ("scan = 3\n", "must be a table"),
        ('[scan]\nper-file-ignores = "x"\n', "must be a table"),
        ('[scan.per-file-ignores]\n"a.py" = ["nope"]\n', "not a rule id"),
    ],
)
def test_invalid_files_raise_config_error(tmp_path, text, message):
    with pytest.raises(ConfigError, match=message):
        load_config(write(tmp_path, text))


def test_missing_file_raises_config_error(tmp_path):
    with pytest.raises(ConfigError, match="cannot read"):
        load_config(tmp_path / "nope.toml")


def test_find_config_looks_inside_the_folder_only(tmp_path):
    folder = tmp_path / "project"
    folder.mkdir()
    assert find_config(folder) is None
    path = write(folder, "")
    assert find_config(folder) == path
    assert find_config(tmp_path) is None


def test_find_config_ignores_a_file_target(tmp_path):
    write(tmp_path, "")
    script = tmp_path / "a.sh"
    script.write_text("echo hi\n", encoding="utf-8")
    assert find_config(script) is None
