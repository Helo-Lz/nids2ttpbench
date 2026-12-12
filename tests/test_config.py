import tempfile
import unittest
from pathlib import Path

from nids2ttpbench.config import load_config


class TestLoadConfig(unittest.TestCase):
    def write(self, text):
        folder = Path(tempfile.mkdtemp())
        path = folder / "config.toml"
        path.write_text(text)
        return path

    def test_relative_paths_resolve_against_the_config_folder(self):
        # The scripts can run from any working directory (for example a parent project).
        path = self.write('[casinolimit]\ndata_dir = "data"\nbuild_dir = "/abs/build"\n')
        config = load_config(path)
        self.assertEqual(config["casinolimit"]["data_dir"], path.parent.resolve() / "data")
        self.assertEqual(config["casinolimit"]["build_dir"], Path("/abs/build"))

    def test_misspelled_key_fails(self):
        # A typo must not silently fall back to some default path.
        path = self.write('[casinolimit]\ndata_directory = "d"\nbuild_dir = "b"\n')
        with self.assertRaises(ValueError):
            load_config(path)

    def test_missing_file_names_the_example(self):
        with self.assertRaisesRegex(FileNotFoundError, "config.example.toml"):
            load_config(Path(tempfile.mkdtemp()) / "config.toml")


if __name__ == "__main__":
    unittest.main()
