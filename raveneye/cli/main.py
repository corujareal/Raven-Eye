from __future__ import annotations
import asyncio
from copy import copy

import click
from rich.console import Console

from raveneye_pkg.constants import TOOL_VERSION
from raveneye_pkg.i18n import LocalDisplayError, current_language, translate
from raveneye_pkg.local_settings import InvalidHome
from ..core.config import load_config
from ..crawler.engine import Crawler
from ..crawler.filters import Scope
from ..core.targets import normalize_targets
from .log_viewer import run_watch, safe_delete, export_category

console = Console()


def _t(key: str) -> str:
    ctx = click.get_current_context(silent=True)
    if ctx is None:
        return translate(current_language(), key)
    if "raveneye.language" not in ctx.meta:
        ctx.meta["raveneye.language"] = current_language()
    return translate(ctx.meta["raveneye.language"], key)


class _LocalFormatter(click.HelpFormatter):
    def write_heading(self, heading):
        labels = {"Commands": _t("Commands"), "Options": _t("Options")}
        super().write_heading(labels.get(heading, heading))

    def write_usage(self, prog, args="", prefix=None):
        labels = {
            "[OPTIONS]": f"[{_t('Options').upper()}]",
            "COMMAND": _t("COMMAND"), "[ARGS]...": f"[{_t('ARGS')}]...",
            "PATH": _t("PATH"), "CATEGORY": _t("CATEGORY"),
        }
        pieces = (labels.get(word, word) for word in args.split())
        super().write_usage(prog, " ".join(pieces), prefix or _t("Usage") + ": ")


class _LocalContext(click.Context):
    formatter_class = _LocalFormatter


class _LocalOption(click.Option):
    def get_help_record(self, ctx):
        record = super().get_help_record(ctx)
        if record is None:
            return None
        flags, description = record
        label = _t("FILE") if self.name == "output" else _t("TEXT")
        if self.required:
            description = description.replace("[required]", "[" + _t("required") + "]")
        return flags.replace(" TEXT", " " + label), description


class _LocalHelp:
    """Resolve descriptions when Click renders help for this invocation."""

    context_class = _LocalContext

    def get_help_option(self, ctx):
        option = super().get_help_option(ctx)
        if option is not None:
            option = copy(option)
            option.help = _t("Show this message and exit.")
        return option

    @property
    def help(self):
        return _t(self._help_key).replace("{version}", TOOL_VERSION) if self._help_key else None

    @help.setter
    def help(self, value):
        self._help_key = value


class _Group(_LocalHelp, click.Group):
    def parse_args(self, ctx, args):
        if not args:  # Keep Click's normal no-argument help.
            return super().parse_args(ctx, args)
        try:
            return super().parse_args(ctx, args)
        except click.UsageError:
            raise _LocalUsageError(_t("Invalid arguments. See --help."), ctx) from None

    def resolve_command(self, ctx, args):
        try:
            return super().resolve_command(ctx, args)
        except click.UsageError:
            raise _LocalUsageError(_t("Invalid arguments. See --help."), ctx) from None


class _LocalFailure(click.ClickException):
    def show(self, file=None):
        click.echo(f"{_t('[ERROR]')} {self.format_message()}", file=file, err=True)


class _LocalUsageError(click.UsageError):
    def show(self, file=None):
        click.echo(self.ctx.get_usage(), file=file, err=True)
        click.echo(f"{_t('[ERROR]')} {self.format_message()}", file=file, err=True)


class _LogCommand(_LocalHelp, click.Command):
    def parse_args(self, ctx, args):
        try:
            return super().parse_args(ctx, args)
        except click.UsageError as exc:
            message = _t("Invalid arguments. See --help.")
            if isinstance(exc, click.MissingParameter):
                names = {"path": _t("PATH"), "category": _t("CATEGORY"), "output": "--output"}
                name = names.get(getattr(exc.param, "name", None))
                if name:
                    message = _t("Missing argument: {name}.").format(name=name)
            elif isinstance(exc, click.BadOptionUsage) and exc.option_name in {"--output", "--confirm"}:
                message = _t("Provide a value for {option}.").format(option=exc.option_name)
            elif isinstance(exc, click.BadParameter) and getattr(exc.param, "name", None) == "path":
                message = _t("The log file is missing or unreadable.")
            raise _LocalUsageError(message, ctx) from None

    def invoke(self, ctx):
        try:
            return super().invoke(ctx)
        except FileExistsError:
            raise _LocalFailure(_t("The output file already exists. Choose another name.")) from None
        except LocalDisplayError as exc:
            raise _LocalFailure(str(exc)) from None
        except InvalidHome:
            raise _LocalFailure(_t(InvalidHome.message)) from None
        except (OSError, ValueError, RuntimeError) as exc:
            message = _t("Could not read or write the file ({error}).")
            raise _LocalFailure(message.format(error=type(exc).__name__)) from None


@click.group(cls=_Group, context_settings={"help_option_names": ["-h", "--help"]})
def main():
    """RavenEye {version} — authorized assessments and local logs."""


@main.command()
@click.argument('urls', nargs=-1, required=True)
@click.option('--output',default='output/crawl.jsonl')
@click.option('--max-pages',default=1000,type=int)
@click.option('--scope',multiple=True,help='Domínio ou curinga permitido; ex.: example.com ou *.example.com')
@click.option('--exclude',multiple=True,help='Padrões de URL ou domínio excluídos')
@click.option('--headless/--no-headless', default=None,
              help='Renderiza shells SPA com Playwright e registra XHR/fetch em escopo; desativado por padrão.')
def crawler(urls,output,max_pages,scope,exclude,headless):
    cfg=load_config(); cfg.max_pages=max_pages
    if headless is not None:
        cfg.headless_rendering = headless
    batch=normalize_targets(urls, enabled=cfg.multi_target_enabled, max_targets=cfg.max_targets)
    if not batch.urls: raise click.ClickException('Nenhum URL válido informado.')
    if not cfg.multi_target_enabled and len(urls) > 1: raise click.ClickException('Múltiplos alvos estão desativados nas configurações.')
    s=Scope(domains=set(scope) if scope else None, excludes=set(exclude))
    for index, target in enumerate(batch.urls):
        crawler_run = Crawler(cfg,scope=s)
        asyncio.run(crawler_run.crawl(
            [target], output, append_output=index > 0,
            retain_results=False, retain_forms=False,
        ))
        crawled = crawler_run.telemetry.counts.get('urls_crawled', 0)
        console.print(f'[green]Alvo concluído:[/green] {crawled} URLs ({target})')
    console.print(f'[green]Rastreamento concluído:[/green] {len(batch.urls)} alvo(s)')

@main.command("log-watch", cls=_LogCommand)
@click.argument("path", type=click.Path(exists=True, dir_okay=False, readable=True))
def log_watch(path):
    """Watch a local log until interrupted."""
    try:
        run_watch(path, language=current_language())
    except KeyboardInterrupt:
        click.echo("[WATCH] " + _t("stopped."))


@main.command("log-delete", cls=_LogCommand)
@click.argument("path")
@click.option("--confirm", cls=_LocalOption)
def log_delete(path, confirm):
    """Move a log to .raveneye_trash without permanently deleting it."""
    if confirm is None:
        confirm = click.prompt(_t("Type 'SIM' to confirm: "), prompt_suffix="")
    dest = safe_delete(path, confirmation=confirm)
    click.echo(_t("Moved to: {path}").format(path=dest))


@main.command("log-export", cls=_LogCommand)
@click.argument("path")
@click.argument("category")
@click.option("--output", required=True, cls=_LocalOption)
def log_export(path, category, output):
    """Export records from a JSONL category to CSV, JSONL or PDF."""
    dest = export_category(path, category, output)
    click.echo(_t("Exported to: {path}").format(path=dest))


@main.command("version", cls=_LogCommand)
def version():
    """Display the installed version."""
    click.echo(f"RavenEye {TOOL_VERSION} — " + _t("I see you"))


if __name__ == "__main__":
    main()
