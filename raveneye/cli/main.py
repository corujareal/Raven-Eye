from __future__ import annotations
import asyncio
import click
from rich.console import Console
from ..core.config import load_config
from ..crawler.engine import Crawler
from ..crawler.filters import Scope
from ..core.targets import normalize_targets
from ..core.terminal_safety import strip_terminal_controls
from .log_viewer import watch as watch_log, safe_delete, export_category

console=Console()

@click.group(context_settings={"help_option_names": ["-h", "--help"]})
def main():
    """RavenEye 7.0.0 — reconhecimento e auditoria autorizada."""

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

@main.command('scan')
@click.argument('urls', nargs=-1, required=True)
@click.option('--crawl-file',default=None,help='JSONL; só são verificadas URLs do host informado ou de seus subdomínios')
@click.option('--report',type=click.Choice(['txt','json','html','csv','markdown','pdf']),default='txt',help='Formato do relatório')
@click.option('--output',default='output/report.txt')
def scan(urls,crawl_file,report,output):
    """Comando descontinuado. Não executa verificações nem produz relatório."""
    raise click.ClickException("Scanner de vulnerabilidades descontinuado; nenhum teste será executado. Use crawler somente para descoberta autorizada.")

@main.command('inspect')
@click.argument('urls', nargs=-1, required=True)
@click.option('--output', default='output/inspect.json')
def inspect(urls, output):
    """Comando descontinuado."""
    raise click.ClickException("Scanner de vulnerabilidades descontinuado; nenhum teste será executado. Use crawler somente para descoberta autorizada.")

@main.command('full-scan')
@click.argument('urls', nargs=-1, required=True)
@click.option('--output-dir',default='output/full-scan')
@click.option('--max-pages',default=100,type=int)
@click.option('--scope',multiple=True)
@click.option('--exclude',multiple=True)
def full_scan(urls, output_dir, max_pages, scope, exclude):
    """Comando descontinuado."""
    raise click.ClickException("Scanner de vulnerabilidades descontinuado; nenhum teste será executado. Use crawler somente para descoberta autorizada.")


@main.command('log-watch')
@click.argument('path')
def log_watch(path):
    """Acompanha um arquivo de log do RavenEye até ser interrompido."""
    try:
        asyncio.run(watch_log(path))
    except KeyboardInterrupt:
        raise click.exceptions.Exit(130) from None
    except (OSError, ValueError):
        raise click.ClickException("Não foi possível ler o arquivo de log.") from None

@main.command('log-delete')
@click.argument('path')
@click.option('--confirm', prompt='Digite SIM para confirmar')
def log_delete(path, confirm):
    """Move um log para .raveneye_trash sem apagá-lo permanentemente."""
    try:
        dest = safe_delete(path, confirmation=confirm)
    except (OSError, ValueError):
        raise click.ClickException("Operação recusada ou arquivo indisponível.") from None
    console.print("Movido para: " + strip_terminal_controls(str(dest)), markup=False, highlight=False)

@main.command('log-export')
@click.argument('path')
@click.argument('category')
@click.option('--output', required=True)
def log_export(path, category, output):
    """Exporta achados de uma categoria JSONL para CSV, JSONL ou PDF."""
    try:
        dest = export_category(path, category, output)
    except (OSError, ValueError):
        raise click.ClickException("Falha na exportação; verifique a origem, o formato e o destino.") from None
    console.print("Exportado: " + strip_terminal_controls(str(dest)), markup=False, highlight=False)

@main.command('version')
def version(): console.print('RavenEye 7.0.0 — See Beyond the Surface')

if __name__=='__main__': main()
