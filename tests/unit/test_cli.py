def test_version_flag_prints_the_package_version():
    from kyberlift import __version__
    from kyberlift.cli.main import app
    from typer.testing import CliRunner

    result = CliRunner().invoke(app, ["--version"])
    assert result.exit_code == 0 and result.output.strip() == f"kyberlift {__version__}"
