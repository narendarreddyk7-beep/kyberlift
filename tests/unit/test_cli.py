def test_version_flag_prints_the_package_version():
    from kyberlift import __version__
    from kyberlift.cli.main import app
    from typer.testing import CliRunner

    result = CliRunner().invoke(app, ["--version"])
    assert result.exit_code == 0 and result.output.strip() == f"kyberlift {__version__}"


def test_release_notes_come_from_the_changelog(tmp_path):
    import importlib.util

    from ..conftest import REPO_ROOT

    spec = importlib.util.spec_from_file_location("release_notes", REPO_ROOT / "scripts" / "release_notes.py")
    notes = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(notes)
    log = "# Changelog\n\n## Unreleased\n\n- next\n\n## 1.2.0 - 2026-01-01\n\nHello.\n\n### Fixed\n- a\n\n## 1.1.0\n\n- old\n"
    assert notes.section("1.2.0", log) == "Hello.\n\n### Fixed\n- a"
    assert notes.section("1.2", log) == ""  # no prefix matches
    assert notes.section("9.9.9", log) == ""
