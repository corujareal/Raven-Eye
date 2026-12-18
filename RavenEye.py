#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==================================================================
                 RAVEN EYE - I see you
==================================================================
                 Propriedade: TΛNDΛI SΞC
                      Feito por: Thiago
"""


from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

# Bootstrap de ambiente: quando o projeto e executado a partir do proprio diretorio,
# o launcher prefere o interpretador do venv ativo e nao exige um caminho absoluto.
PROJECT_ROOT = Path(__file__).resolve().parent
# Installed releases keep third-party packages in `_vendor` so the installer
# remains independent of venv activation and system site-packages.
_VENDOR_DIR = PROJECT_ROOT / "_vendor"
if _VENDOR_DIR.is_dir() and str(_VENDOR_DIR) not in sys.path:
    sys.path.insert(0, str(_VENDOR_DIR))
# Se chamado como `sudo python3 RavenEye.py`, use automaticamente o venv local
# quando ele existir. Isso evita exigir caminho absoluto do interpretador.
_LOCAL_VENV_PY = PROJECT_ROOT / ".venv" / "bin" / "python3"
if hasattr(os, "geteuid") and os.geteuid() == 0 and not os.environ.get("VIRTUAL_ENV") and _LOCAL_VENV_PY.exists():
    if Path(sys.executable).resolve() != _LOCAL_VENV_PY.resolve():
        os.execv(str(_LOCAL_VENV_PY), [str(_LOCAL_VENV_PY), str(Path(__file__).resolve()), *sys.argv[1:]])
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

def _venv_site_packages() -> list[str]:
    candidates = []
    v = os.environ.get("VIRTUAL_ENV")
    if v:
        candidates.extend([
            str(Path(v) / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages"),
            str(Path(v) / "Lib" / "site-packages"),
        ])
    return [x for x in candidates if Path(x).is_dir()]

for _sp in _venv_site_packages():
    if _sp not in sys.path:
        sys.path.insert(0, _sp)


from raveneye_pkg.constants import TOOL_VERSION
from raveneye_pkg.credits import verify_integrity
from raveneye_pkg.i18n import LocalDisplayError, current_language, saved_language, translate

_BOOTSTRAP_LANGUAGE = saved_language() if __name__ == "__main__" else None


def _t(key: str) -> str:
    return translate(current_language(fallback=_BOOTSTRAP_LANGUAGE), key)



# ==================================================================
# ARGPARSE — CLI unificada (mantém compatibilidade com a CLI legada)
# ==================================================================


def _add_common_target_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("url", nargs="?", help="URL alvo")
    parser.add_argument("-o", "--output", help="Nome base/diretório de saída")
    parser.add_argument("--scope", action="append", default=[], help="Domínio/escopo permitido; pode ser repetido")
    parser.add_argument("--exclude", action="append", default=[], help="Padrão de exclusão; pode ser repetido")
    parser.add_argument("-v", "--verbose", type=int, choices=[0, 1, 2, 3], default=0)
    parser.add_argument("-q", "--quiet", action="store_true", help="Suprime ASCII art e mensagens decorativas")


class _LocalFormatter(argparse.RawDescriptionHelpFormatter):
    """Keep diagnostic help translated even without third-party dependencies."""

    def add_usage(self, usage, actions, groups, prefix=None):
        super().add_usage(usage, actions, groups, _t("Usage") + ": " if prefix is None else prefix)

    def start_section(self, heading):
        titles = {"options": _t("Options"), "positional arguments": _t("Positional arguments")}
        super().start_section(titles.get(heading, heading))


class _RootParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse embeds unknown commands and option values in the message.
        self.print_usage(sys.stderr)
        self.exit(2, f"{_t('[ERROR]')} {_t('Invalid arguments. See --help.')}\n")


class _CommandParser(argparse.ArgumentParser):
    """Keep local usage errors in the selected language without echoing input."""

    def __init__(self, *args, local_command=False, **kwargs):
        self.local_command = local_command
        if local_command:
            kwargs["exit_on_error"] = False
        super().__init__(*args, **kwargs)

    def parse_known_args(self, args=None, namespace=None):
        if not self.local_command:
            return super().parse_known_args(args, namespace)
        reason = _t("Invalid arguments. See --help.")
        try:
            values, extras = super().parse_known_args(args, namespace)
        except argparse.ArgumentError as exc:
            # argument_name is the declared flag, never the supplied value.
            option = (exc.argument_name or "").split("/")[-1]
            flags = {"--format", "--output", "--category", "--watch", "--delete", "--export"}
            if option in flags and "expected one argument" in exc.message:
                reason = _t("Provide a value for {option}.").format(option=option)
            elif option == "--format":
                reason = " ".join((_t("Invalid format."), _t("Available formats:"), ", ".join(_REPORT_FORMATS)))
        else:
            if not extras:
                return values, extras
        self.print_usage(sys.stderr)
        self.exit(2, f"{_t('[ERROR]')} {reason}\n")


_REPORT_FORMATS = ("txt", "json", "html", "csv", "markdown", "pdf")
_FORMAT_LABELS = ", ".join("Markdown" if fmt == "markdown" else fmt.upper() for fmt in _REPORT_FORMATS)


def _local_parser(sub, name: str, description: str) -> argparse.ArgumentParser:
    command = sub.add_parser(name, help=description, description=description, add_help=False, local_command=True,
                             formatter_class=_LocalFormatter)
    command.add_argument("-h", "--help", action="help", help=_t("Show this message and exit."))
    return command


def _build_argparser() -> argparse.ArgumentParser:
    parser = _RootParser(
        prog="raven",
        description=f"RavenEye v{TOOL_VERSION} — {_t('I see you')}\n\n" + _t("Open the interactive menu without arguments."),
        formatter_class=_LocalFormatter,
        add_help=False,
    )
    parser.add_argument("-h", "--help", action="help", help=_t("Show this message and exit."))
    parser.add_argument("--version", action="version", help=_t("Display the installed version."),
                        version=f"RavenEye {TOOL_VERSION} — {_t('I see you')}")
    sub = parser.add_subparsers(dest="command", metavar=_t("COMMAND"), prog=parser.prog,
                                parser_class=_CommandParser)

    # Crawler
    p = sub.add_parser("crawler", aliases=["crawl"], help=_t("WEB CRAWLER MAPPING"))
    _add_common_target_options(p)
    p.add_argument("-d", "--depth", type=int)
    p.add_argument("-p", "--pages", type=int)
    p.add_argument("-t", "--threads", type=int)
    p.add_argument("--engine", choices=["legacy", "async"], default="legacy",
                   help="Motor do crawler; legacy preserva relatórios/enriquecimentos atuais")
    p.add_argument("--headless", action="store_true",
                   help="Renderiza shells SPA e captura XHR/fetch em escopo; exige --engine async")
    p.add_argument("--proxy")
    p.add_argument("-n", "--nmap", action="store_true", help="Ativa enriquecimento Nmap")
    p.add_argument("-s", "--shodan", action="store_true", help="Ativa enriquecimento Shodan")

    # NUKE / offensive: mantém uma entrada CLI clara, mas continua governado pela confirmação/autorização.
    p = sub.add_parser("nuke", help="NUKE/C4")
    _add_common_target_options(p)
    p.add_argument("-r", "--root", action="store_true", help="Solicita modo privilegiado autorizado")

    p = sub.add_parser("offensive", help=_t("OFFENSIVE WEB CRAWLER"))
    _add_common_target_options(p)
    p.add_argument("-r", "--root", action="store_true", help="Solicita modo privilegiado autorizado")

    p = sub.add_parser("bruteforce", help=_t("BRUTE FORCE"))
    _add_common_target_options(p)
    p.add_argument("-r", "--root", action="store_true", help="Solicita modo privilegiado autorizado")

    p = _local_parser(sub, "report", _t("Local reports"))
    p.add_argument("source", nargs="?", metavar="JSON", help=_t("Existing JSON report"))
    p.add_argument("--version", action="store_true", help=_t("List formats"))
    p.add_argument("-f", "--format", choices=_REPORT_FORMATS, default="pdf", help=_t("Report format"))
    p.add_argument("-o", "--output", default="report", metavar=_t("FILE"), help=_t("Output file"))

    p = _local_parser(sub, "database", _t("Check the local database"))
    p.add_argument("-i", "--integrity", action="store_true", help=_t("Integrity check"))

    p = _local_parser(sub, "logs", _t("Local logs"))
    actions = p.add_mutually_exclusive_group()
    actions.add_argument("-w", "--watch", metavar=_t("FILE"), help=_t("Watch a log for new entries"))
    actions.add_argument("-d", "--delete", metavar=_t("FILE"), help=_t("Move a file to the trash after confirmation"))
    actions.add_argument("-e", "--export", metavar=_t("FILE"), help=_t("Export entries from a JSONL file"))
    p.add_argument("-c", "--category", metavar=_t("NAME"), help=_t("Category to export"))
    p.add_argument("-o", "--output", metavar=_t("FILE"), help=_t("Output file"))

    p = _local_parser(sub, "doctor", _t("Local diagnostics"))
    p.add_argument("-j", "--json", action="store_true", help=_t("Show JSON"))

    # Compatibilidade 100% com a CLI antiga: estes argumentos continuam válidos sem subcomando.
    parser.add_argument("--url", "-u", dest="legacy_url")
    parser.add_argument("--mode", "-m", choices=["crawler", "offensive", "bruteforce", "nuke"], default=None)
    parser.add_argument("--depth", "-d", dest="legacy_depth", type=int)
    parser.add_argument("--pages", "-p", dest="legacy_pages", type=int)
    parser.add_argument("--proxy", dest="legacy_proxy")
    parser.add_argument("--output", "-o", dest="legacy_output")
    parser.add_argument("--threads", "-t", dest="legacy_threads", type=int)
    parser.add_argument("--verbose", "-v", dest="legacy_verbose", type=int, choices=[0, 1, 2, 3], default=0)
    parser.add_argument("-S", "--scope", dest="legacy_scope", help="Arquivo/padrão de escopo permitido")
    parser.add_argument("-n", "--nmap", action="store_true", dest="legacy_nmap", help="Ativa enriquecimento Nmap")
    parser.add_argument("-s", "--shodan", action="store_true", dest="legacy_shodan", help="Ativa enriquecimento Shodan")
    parser.add_argument("-r", action="store_true", dest="legacy_root", help="Modo privilegiado autorizado")
    parser.add_argument("--quiet", "-q", action="store_true", dest="legacy_quiet")
    parser.add_argument("--log-file", dest="legacy_log_file")
    return parser


def _check_local_database() -> None:
    """Keep the success marker stable and never initialize a missing database."""
    try:
        import sqlite3
    except ImportError:
        raise SystemExit("integrity=FAILED\n" + _t("This Python installation lacks SQLite support.")) from None
    from raveneye_pkg.database import check_existing_database
    from raveneye_pkg.local_settings import diagnostic_database_path

    try:
        path = diagnostic_database_path()
    except (OSError, ValueError, RuntimeError):
        message = _t("Cannot determine the database path. Check the settings file.")
    else:
        try:
            if check_existing_database(path):
                print("integrity=OK")
                return
            message = _t("The SQLite integrity check failed.")
        except FileNotFoundError:
            message = _t("Database not found. No file was created.")
        except PermissionError:
            message = _t("Permission denied when opening the local database.")
        except (OSError, ValueError, sqlite3.Error):
            message = _t("Could not verify the SQLite database.")
    raise SystemExit("integrity=FAILED\n" + message)


def _show_doctor(as_json: bool) -> None:
    """Check persisted settings without initializing the interactive application."""
    import json
    from raveneye_pkg.doctor import browser_diagnostic, run_doctor, render_doctor

    result = run_doctor()
    language = current_language(fallback=_BOOTSTRAP_LANGUAGE)
    if as_json:
        check = result["headless_rendering"]
        check["diagnostic"] = browser_diagnostic(check["available"], check["diagnostic"], language)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(render_doctor(result, language))
    if not result.get("ok"):
        raise SystemExit(1)


# Parse once before importing optional UI packages. Help, version and local
# diagnostics stay usable even when the installation is incomplete.
if __name__ == "__main__":
    _args = _build_argparser().parse_args()
    if _args.command == "database":
        verify_integrity()
        _check_local_database()
        raise SystemExit(0)
    if _args.command == "doctor":
        _show_doctor(_args.json)
        raise SystemExit(0)
    if _args.command == "report" and _args.version:
        print(_t("Available formats:"), _FORMAT_LABELS)
        raise SystemExit(0)


from raveneye_pkg import state
from raveneye.core.private_files import log_files
from raveneye_pkg.local_settings import LOG_BACKUPS, InvalidHome, StorageConflict, log_path
from raveneye_pkg.state import set_verbose, _setup_logger, logger, check_dependencies
from raveneye_pkg.config_io import load_config, get_api_key
from raveneye_pkg.database import initialize as initialize_database, integrity_check as database_integrity_check


from raveneye_pkg.menus import menu_principal, _run_crawler, _load_scope


def _apply_cli_runtime(args) -> None:
    verbose = getattr(args, "verbose", getattr(args, "legacy_verbose", 0)) or 0
    if verbose:
        state.VERBOSE_LEVEL = verbose
        set_verbose(verbose)
    if getattr(args, "quiet", False) or getattr(args, "legacy_quiet", False):
        state.QUIET_MODE = True


def _run_command(args) -> bool:
    """Executa a CLI nova. Retorna False quando não há subcomando."""
    command = getattr(args, "command", None)
    if not command:
        return False
    _apply_cli_runtime(args)
    if command in {"crawler", "crawl"}:
        if not args.url: raise SystemExit("crawler: URL obrigatória")
        if args.engine == "async":
            _run_async_crawler(args)
            return True
        if args.headless:
            raise SystemExit("crawler --headless exige --engine async")
        if args.proxy: state.config["proxy"] = args.proxy
        if args.threads: state.config["max_workers"] = max(1, min(20, args.threads))
        opts={"wayback":False,"nmap":args.nmap,"shodan":args.shodan}
        cli_scope = sorted(set(_load_scope()) | set(args.scope or []))
        _run_crawler(
            opts, args.url, args.pages or state.config["max_pages"],
            args.depth or state.config["max_depth"], base_prefix=args.output or "RavenEye_crawler",
            scope_domains_override=cli_scope, scope_excludes=set(args.exclude or []),
        )
        return True
    if command in {"nuke", "offensive", "bruteforce"}:
        # O modo interativo existente continua sendo a autoridade para as operações governadas.
        # A CLI explícita evita executar um fluxo privilegiado sem a confirmação já existente.
        print("Este comando usa o fluxo interativo governado do RavenEye. Execute sem subcomando para abrir o menu principal.")
        menu_principal()
        return True
    if command == "report":
        if not args.source:
            print(_t("Available formats:"), _FORMAT_LABELS)
            return True
        from raveneye_pkg.reports import convert_report
        dest = convert_report(args.source, args.output, args.format)
        print(_t("Exported to: {path}").format(path=dest))
        return True
    if command == "logs":
        from raveneye.cli.log_viewer import run_watch, safe_delete, export_category

        if args.watch:
            try:
                run_watch(args.watch, language=current_language())
            except KeyboardInterrupt:
                print("[WATCH] " + _t("stopped."))
        elif args.delete:
            prompt = _t("Type 'SIM' to move this file to .raveneye_trash/: ")
            dest = safe_delete(args.delete, confirmation=input(prompt))
            print(_t("Moved to: {path}").format(path=dest))
        elif args.export:
            if not args.category or not args.output:
                raise SystemExit(_t("Missing --category or --output."))
            dest = export_category(args.export, args.category, args.output)
            print(_t("Exported to: {path}").format(path=dest))
        else:
            raise SystemExit(_t("Select a log action."))
        return True
    return False


def _run_async_crawler(args) -> None:
    """Run the additive async crawler for basic, scoped HTTP discovery."""
    if args.nmap or args.shodan or args.proxy or state.config.get("proxy"):
        raise SystemExit(
            "crawler --engine async não oferece Nmap, Shodan ou proxy; use --engine legacy para preservar esses recursos."
        )
    import asyncio
    import datetime
    import re
    from urllib.parse import urlsplit
    from raveneye.core.config import load_config as load_async_config
    from raveneye.core.targets import normalize_target
    from raveneye.crawler.engine import Crawler
    from raveneye.crawler.filters import Scope

    target = normalize_target(args.url)
    if not target:
        raise SystemExit("crawler: URL HTTP(S) inválida")
    config = load_async_config()
    config.headless_rendering = bool(
        args.headless or state.config.get("headless_rendering", False)
        or config.headless_rendering
    )
    config.max_pages = max(1, int(args.pages or state.config.get("max_pages", config.max_pages)))
    config.crawl_max_depth = max(0, int(args.depth if args.depth is not None else state.config.get("max_depth", config.crawl_max_depth)))
    if args.threads:
        workers = max(1, min(1000, int(args.threads)))
        config.concurrency = workers
        config.worker_count = workers
        config.connection_limit = max(config.connection_limit, workers)

    scope_domains = set(config.scope.include_domains) | set(args.scope or [])
    if not scope_domains:
        scope_domains = None
    excludes = set(config.scope.exclude) | set(args.exclude or [])
    scope = Scope(
        domains=scope_domains,
        excludes=excludes,
        regex=list(config.scope.include_regex),
        paths=list(config.scope.include_paths),
    )
    if args.output:
        output = Path(args.output).expanduser()
        if output.exists() and output.is_dir():
            output = output / "crawl.jsonl"
        elif output.suffix.lower() != ".jsonl":
            output = output.with_suffix(output.suffix + ".jsonl" if output.suffix else ".jsonl")
    else:
        host = re.sub(r"[^a-zA-Z0-9_.-]", "_", urlsplit(target).hostname or "target")
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        output = Path("reports") / f"async-crawl_{host}_{stamp}.jsonl"
    output.parent.mkdir(parents=True, exist_ok=True)
    crawler = Crawler(config, scope=scope)
    asyncio.run(crawler.crawl([target], str(output), retain_results=False, retain_forms=False))
    count = crawler.telemetry.snapshot().get("urls_crawled", 0)
    print(f"Crawler async concluído: {count} respostas registradas em {output.resolve()}")
    print(f"JSONL versionado: {output.with_name(output.stem + '_forms.jsonl').resolve()} (formulários)")


def _run_noninteractive(args: argparse.Namespace) -> None:
    """Executa a CLI legada, preservada para backward compatibility."""
    if args.legacy_proxy: state.config["proxy"] = args.legacy_proxy
    if args.legacy_threads: state.config["max_workers"] = max(1, min(20, args.legacy_threads))
    if args.legacy_verbose:
        state.VERBOSE_LEVEL = args.legacy_verbose; set_verbose(args.legacy_verbose)
    if args.legacy_scope: state.config["scope_file"] = args.legacy_scope
    target = args.legacy_url
    if not target.startswith(("http://", "https://")): target = "https://" + target
    mp=args.legacy_pages or state.config["max_pages"]; md=args.legacy_depth or state.config["max_depth"]
    mode=args.mode or "crawler"
    opts={"wayback":mode in {"offensive","nuke"},"shodan":args.legacy_shodan or mode in {"offensive","nuke"},"nmap":args.legacy_nmap or mode in {"offensive","nuke"}}
    _run_crawler(opts,target,mp,md,root_mode=bool(args.legacy_root),base_prefix=args.legacy_output or f"RavenEye_{mode}")


# ==================================================================
# MAIN
# ==================================================================
def main(args=None) -> None:
    """Ponto de entrada principal."""

    # Checagem de integridade dos créditos ANTES de qualquer outra coisa.
    # Também é checada a cada iteração do menu principal (raveneye_pkg/menus.py),
    # então remover esta chamada isoladamente não desativa a proteção.
    verify_integrity()

    # Parse informational commands before loading configuration or initializing
    # the database. In particular, `raven -h` and `raven report --version` must
    # remain read-only and usable while an installation is being diagnosed.
    if args is None:
        args = _build_argparser().parse_args()

    if args.command == "report" and args.version:
        print(_t("Available formats:"), _FORMAT_LABELS)
        return

    if args.command == "database":
        _check_local_database()
        return

    if args.command == "doctor":
        _show_doctor(args.json)
        return

    if args.command in {"report", "logs"}:
        import sqlite3
        previous = state.config
        try:
            if not previous:
                state.config = load_config()
            _run_command(args)
        except FileExistsError:
            raise SystemExit(_t("The output file already exists. Choose another name.")) from None
        except LocalDisplayError as exc:
            raise SystemExit(str(exc)) from None
        except InvalidHome:
            raise SystemExit(_t(InvalidHome.message)) from None
        except (OSError, ValueError, TypeError, RuntimeError, sqlite3.Error) as exc:
            raise SystemExit(_t("Could not read or write the file ({error}).").format(error=type(exc).__name__)) from None
        finally:
            state.config = previous
        return

    state.config = load_config()
    if state.config.get("_config_unreadable"):
        raise SystemExit(_t("Cannot read settings. File paths could not be verified."))
    try:
        log_file = getattr(args, "legacy_log_file", None) or log_path(state.config)
        if log_file:
            log_files(Path(log_file), LOG_BACKUPS)
    except InvalidHome:
        raise SystemExit(_t(InvalidHome.message)) from None
    except PermissionError:
        raise SystemExit(_t("Permission denied when opening the log file.")) from None
    except (OSError, ValueError, RuntimeError) as exc:
        raise SystemExit(_t("Could not open the log file ({error}).").format(error=type(exc).__name__)) from None
    if log_file:
        state.config["_active_log_path"] = str(log_file)
    try:
        initialize_database(state.config)
        if not database_integrity_check():
            raise SystemExit(_t("The SQLite integrity check failed."))
    except (InvalidHome, StorageConflict) as exc:
        raise SystemExit(_t(exc.message)) from None
    except PermissionError:
        raise SystemExit(_t("Permission denied when opening the local database.")) from None
    except Exception as exc:
        raise SystemExit(_t("Local database unavailable ({error}).").format(error=type(exc).__name__)) from None
    state.SHODAN_API_KEY = get_api_key("shodan")
    state.VIRUSTOTAL_API_KEY = get_api_key("virustotal")
    state.GOOGLE_CSE_API_KEY = get_api_key("google_cse")
    state.CENSYS_API_KEY = get_api_key("censys")
    state.NETLAS_API_KEY = get_api_key("netlas")
    state.LEAKIX_API_KEY = get_api_key("leakix")
    state.VERBOSE_LEVEL = state.config.get("verbose", 0)
    set_verbose(state.VERBOSE_LEVEL)

    if not _setup_logger(str(log_file) if log_file else "", state.config.get("log_level", "WARNING")):
        raise SystemExit(1)
    state.logger.info(_t("Local database initialized."))
    state.logger.info(_t("RavenEye v{version} started (PID {pid}).").format(version=TOOL_VERSION, pid=os.getpid()))

    if getattr(args, "legacy_quiet", False):
        state.QUIET_MODE = True

    check_dependencies()
    if _run_command(args):
        return
    if args.legacy_url:
        _run_noninteractive(args)
        return
    menu_principal()

if __name__ == "__main__":
    try:
        main(_args)
    except EOFError:
        print(_t("End of input."), file=sys.stderr)
        raise SystemExit(1)
