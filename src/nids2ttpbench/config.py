"""Local settings of the benchmark, read from `config.toml` at the repository root.

`config.toml` is not committed: copy `config.example.toml` and set the paths.
Relative paths are relative to the folder of the config file, so they do not
depend on the working directory (for example when this repository is a
submodule of a pipeline project).
"""

import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIG_PATH = REPO_ROOT / "config.toml"

# section -> keys; every key is a path
KEYS = {"casinolimit": {"data_dir", "build_dir"}}


def load_config(path: Path = CONFIG_PATH) -> dict[str, dict[str, Path]]:
    """Return the config with every path resolved.

    Raises:
        FileNotFoundError: If the config file does not exist.
        ValueError: If a section or key is missing or unknown.
    """
    if not path.exists():
        raise FileNotFoundError(f"{path} not found: copy config.example.toml to config.toml "
                                "and set the paths")
    raw = tomllib.loads(path.read_text())
    if set(raw) != set(KEYS):
        raise ValueError(f"{path}: sections must be {sorted(KEYS)}, found {sorted(raw)}")
    config = {}
    for section, keys in KEYS.items():
        if set(raw[section]) != keys:
            raise ValueError(f"{path}: [{section}] keys must be {sorted(keys)}, "
                             f"found {sorted(raw[section])}")
        config[section] = {key: (path.parent / Path(value).expanduser()).resolve()
                           for key, value in raw[section].items()}
    return config
