from __future__ import annotations

import logging
import sys
from pathlib import Path

import click

from .modules.auth_flaws import AuthFlawsModule
from .modules.idor import IdorModule
from .modules.sqli import SqlInjectionModule
from .modules.stored_xss import StoredXssModule
from .report import has_blocking, render_json, render_text
from .scanner import LoginConfig, Scanner

ALL_MODULES = {
    "sqli": SqlInjectionModule,
    "stored_xss": StoredXssModule,
    "idor": IdorModule,
    "auth_flaws": AuthFlawsModule,
}


def _build_modules(selected: tuple[str, ...]) -> list:
    if not selected:
        return [cls() for cls in ALL_MODULES.values()]
    unknown = set(selected) - ALL_MODULES.keys()
    if unknown:
        raise click.BadParameter(f"unknown module(s): {', '.join(sorted(unknown))}")
    return [ALL_MODULES[name]() for name in selected]


def _build_login(
    url: str | None,
    username: str | None,
    password: str | None,
    username_field: str,
    password_field: str,
) -> LoginConfig | None:
    provided = {"--login-url": url, "--login-username": username, "--login-password": password}
    set_flags = [name for name, val in provided.items() if val]
    if not set_flags:
        return None
    if len(set_flags) < 3:
        missing = [name for name, val in provided.items() if not val]
        raise click.BadParameter(
            f"login requires all of --login-url, --login-username, --login-password "
            f"(missing: {', '.join(missing)})"
        )
    return LoginConfig(
        url=url, username=username, password=password,
        username_field=username_field, password_field=password_field,
    )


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
@click.option("--login-url", help="URL of a login form; pass with --login-username/--login-password to scan as an authenticated user.")
@click.option("--login-username", help="Username for login.")
@click.option("--login-password", help="Password for login.")
@click.option("--login-username-field", default="username", show_default=True, help="Form field name for the username.")
@click.option("--login-password-field", default="password", show_default=True, help="Form field name for the password.")
@click.option("-v", "--verbose", is_flag=True, help="Verbose logging.")
def main(
    url: str,
    modules: tuple[str, ...],
    json_path: Path | None,
    timeout: float,
    max_pages: int,
    test_all_forms: bool,
    login_url: str | None,
    login_username: str | None,
    login_password: str | None,
    login_username_field: str,
    login_password_field: str,
    verbose: bool,
) -> None:
    """Scan a target web application for common vulnerabilities."""
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
    )

    login = _build_login(
        login_url, login_username, login_password,
        login_username_field, login_password_field,
    )
    options: dict = {"test_all_forms": test_all_forms}
    if login is not None:
        # Some pages are unreachable once logged in (nav doesn't show /login
        # to authenticated users), so hand modules an explicit hint of where
        # the login form lives.
        options["login_url"] = login.url
    module_instances = _build_modules(modules)
    scanner = Scanner(module_instances, timeout=timeout, max_pages=max_pages)
    findings = scanner.run(url, options=options, login=login)

    click.echo(render_text(findings))

    if json_path is not None:
        json_path.write_text(render_json(findings))
        click.echo(f"JSON report written to {json_path}", err=True)

    if has_blocking(findings):
        sys.exit(1)


if __name__ == "__main__":
    main()
