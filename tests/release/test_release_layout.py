from pathlib import Path


def test_project_root_contains_expected_entrypoints():
    root = Path(__file__).resolve().parents[2]
    assert (root / "RavenEye.py").is_file()
    assert (root / "pyproject.toml").is_file()
    assert (root / "installer" / "install.sh").is_file()
    assert (root / "installer" / "uninstall.sh").is_file()
    assert (root / "raveneye").is_dir()
    assert (root / "raveneye_pkg").is_dir()


def test_legacy_layer_is_explicitly_present_for_backward_compatibility():
    root = Path(__file__).resolve().parents[2]
    assert (root / "raveneye_pkg" / "menus.py").is_file()

# Archive root and exclusion behavior is exercised with a committed synthetic
# checkout in test_release_hygiene.py; offline CI does not contain .git.
