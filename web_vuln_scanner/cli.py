from __future__ import annotations

import logging
import sys
from pathlib import Path

import click

from .modules.sqli import SqlInjectionModule
from .report import has_blocking, render_json, render_text
from .scanner import Scanner

ALL_MODULES = {
    "sqli": SqlInjectionModule,
}


def _build_modules(selected: tuple[str, ...]) -> list:
    if not selected:
        return [cls() for cls in ALL_MODULES.values()]
    unknown = set(selected) - ALL_MODULES.keys()
    if unknown:
        raise click.BadParameter(f"unknown module(s): {', '.join(sorted(unknown))}")
    return [ALL_MODULES[name]() for name in selected]


@click.command()
@click.option("--url", required=True, help="Target base URL to scan.")
@click.option(
    "--module", "modules", multiple=True,
    type=click.Choice(sorted(ALL_MODULES.keys())),
    help="Restrict which modules run (default: all).",
)
@click.option("--json", "json_path", type=click.Path(dir_okay=False, path_type=Path), help="Also write JSON report to this file.")
@click.option("--timeout", type=float, default=10.0, show_default=True, help="HTTP request timeout (seconds).")
@click.option("--max-pages", type=int, default=20, show_default=True, help="Crawl page limit.")
@click.option(
    "--test-all-forms", is_flag=True,
    help="Submit every discovered form. By default only search/lookup-style forms are "
         "tested; registration, login, and other forms with password fields are skipped "
         "to avoid spamming them with garbage payloads.",
)
@click.option("-v", "--verbose", is_flag=True, help="Verbose logging.")
def main(
    url: str,
    modules: tuple[str, ...],
    json_path: Path | None,
    timeout: float,
    max_pages: int,
    test_all_forms: bool,
    verbose: bool,
) -> None:
    """Scan a target web application for common vulnerabilities."""
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
    )

    module_instances = _build_modules(modules)
    scanner = Scanner(module_instances, timeout=timeout, max_pages=max_pages)
    findings = scanner.run(url, options={"test_all_forms": test_all_forms})

    click.echo(render_text(findings))

    if json_path is not None:
        json_path.write_text(render_json(findings))
        click.echo(f"JSON report written to {json_path}", err=True)

    if has_blocking(findings):
        sys.exit(1)


if __name__ == "__main__":
    main()
