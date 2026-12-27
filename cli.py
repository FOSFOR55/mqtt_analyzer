from __future__ import annotations

import argparse
from getpass import getpass
from pathlib import Path
import sys

from app.core.models import AnalysisReport, CheckResult, MQTTVersion, TargetConfig, Transport
from app.core.runner import AnalysisRunner
from app.core.scanner import DiscoveredBroker, NetworkScanner, ScanConfig
from app.reporting.html_report import STATUS_LABELS, export_html_report
from app.reporting.json_report import (
    JsonHistoryStore,
    export_json_report,
    export_scan_json_report,
    report_to_dict,
)
from app.reporting.pdf_report import export_pdf_report


CHECKS = {
    "auth": ("Анонимный доступ", False),
    "credentials": ("Стандартные учётные данные", True),
    "tls": ("TLS и сертификат", False),
    "wildcard": ("Подписка на #", False),
    "system": ("Доступ к $SYS/#", False),
    "publish": ("Публикация QoS 1 в изолированный топик", True),
    "acl": ("Фактический ACL двумя клиентами", True),
}
DEFAULT_CHECKS = ("auth", "tls", "wildcard", "system")
PROJECT_DIR = Path(__file__).resolve().parent


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mqtt-analyzer",
        description="MQTT Security Analyzer 2.0 — аудит собственного или разрешённого MQTT-брокера.",
        epilog=(
            "Примеры: python cli.py --target 127.0.0.1 --checks auth,wildcard --json exports/report.json; "
            "python cli.py --scan 192.168.1.0/24 --port 1883 --json exports/scan.json"
        ),
    )
    parser.add_argument("target", nargs="?", help="IP-адрес или имя MQTT-брокера")
    parser.add_argument("--target", "-t", dest="target_option", help="Адрес MQTT-брокера (совместимый вариант)")
    parser.add_argument("--scan", "-s", dest="scan_network", help="IPv4-подсеть для поиска брокеров, например 192.168.1.0/24")
    parser.add_argument("--port", "-p", type=int, default=1883, help="Основной порт (по умолчанию: 1883)")
    parser.add_argument("--workers", type=int, default=32, help="Потоки сканирования: 1–128 (по умолчанию: 32)")
    parser.add_argument(
        "--transport",
        choices=[transport.value for transport in Transport],
        default=Transport.PLAINTEXT.value,
        help="Транспорт: mqtt или mqtts (по умолчанию: mqtt)",
    )
    parser.add_argument(
        "--mqtt-version",
        choices=[version.value for version in MQTTVersion],
        default=MQTTVersion.AUTO.value,
        help="Версия протокола (по умолчанию: auto)",
    )
    parser.add_argument("--timeout", type=float, default=3.0, help="Сетевой таймаут в секундах")
    parser.add_argument("--tls-port", type=int, default=8883, help="Дополнительный TLS-порт")
    parser.add_argument("--ca-file", help="Путь к CA-сертификату для TLS")
    parser.add_argument("--username", help="Имя пользователя для подключения")
    password_group = parser.add_mutually_exclusive_group()
    password_group.add_argument(
        "--ask-password",
        action="store_true",
        help="Запросить пароль скрытым вводом",
    )
    password_group.add_argument(
        "--password-stdin",
        action="store_true",
        help="Прочитать пароль из первой строки стандартного ввода",
    )
    parser.add_argument(
        "--checks",
        help=f"Проверки через запятую: {','.join(CHECKS)}; по умолчанию: {','.join(DEFAULT_CHECKS)}",
    )
    parser.add_argument(
        "--allow-active-tests",
        action="store_true",
        help="Разрешить перебор стандартных паролей и безопасные тестовые публикации",
    )
    parser.add_argument("--credential-limit", type=int, default=3, help="Лимит стандартных комбинаций")
    parser.add_argument("--credential-delay", type=float, default=0.25, help="Пауза между попытками в секундах")
    parser.add_argument("--json", dest="json_path", metavar="PATH", help="Экспортировать JSON-отчёт")
    parser.add_argument("--html", dest="html_path", metavar="PATH", help="Экспортировать автономный HTML-отчёт")
    parser.add_argument("--pdf", dest="pdf_path", metavar="PATH", help="Экспортировать PDF-отчёт A4")
    parser.add_argument(
        "--history-dir",
        type=Path,
        default=PROJECT_DIR / "history",
        metavar="PATH",
        help="Каталог общей истории (по умолчанию: history/ рядом с cli.py)",
    )
    parser.add_argument("--no-history", action="store_true", help="Не сохранять результат в историю")
    parser.add_argument("--list-checks", action="store_true", help="Показать доступные проверки и выйти")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_checks:
        _print_checks()
        return 0

    target_values = [value for value in (args.target, args.target_option) if value]
    if len(target_values) > 1:
        parser.error("укажите адрес либо позиционным аргументом, либо через --target, но не обоими способами")
    if args.scan_network and target_values:
        parser.error("--scan нельзя использовать одновременно с адресом одиночной цели")
    if not args.scan_network and not target_values:
        parser.error("укажите адрес через --target, позиционный аргумент, подсеть через --scan или --list-checks")
    if args.scan_network and (args.html_path or args.pdf_path):
        parser.error("для сканирования подсети доступен общий JSON; HTML и PDF экспортируются из отчёта одиночной цели")

    try:
        selected = _parse_checks(args.checks)
        password = _read_password(args, parser)
        if args.scan_network:
            scan_config = ScanConfig(
                network=args.scan_network.strip(),
                port=args.port,
                transport=Transport(args.transport),
                mqtt_version=MQTTVersion(args.mqtt_version),
                timeout_seconds=args.timeout,
                max_workers=args.workers,
                ca_file=args.ca_file,
            )
            scan_config.validate()
        else:
            target = _target_for_host(args, target_values[0], password)
            target.validate()
    except ValueError as exc:
        parser.error(str(exc))

    try:
        if args.scan_network:
            return _run_scan(args, scan_config, selected, password)
        return _run_single_analysis(args, target, selected)
    except KeyboardInterrupt:
        print("\nОперация прервана пользователем.", file=sys.stderr)
        return 130
    except OSError as exc:
        print(f"Ошибка сохранения отчёта: {exc}", file=sys.stderr)
        return 1


def _target_for_host(args: argparse.Namespace, host: str, password: str | None) -> TargetConfig:
    return TargetConfig(
        host=host.strip(),
        port=args.port,
        transport=Transport(args.transport),
        mqtt_version=MQTTVersion(args.mqtt_version),
        timeout_seconds=args.timeout,
        username=args.username,
        password=password,
        ca_file=args.ca_file,
        tls_port=args.tls_port,
        allow_active_tests=args.allow_active_tests,
        credential_attempt_limit=args.credential_limit,
        credential_attempt_delay_seconds=args.credential_delay,
    )


def _run_single_analysis(
    args: argparse.Namespace,
    target: TargetConfig,
    selected: list[str],
) -> int:
    report = _analyze_target(target, selected)
    if not args.no_history:
        history_path = JsonHistoryStore(args.history_dir).save(report)
        print(f"История: {history_path}")
    if args.json_path:
        print(f"JSON: {export_json_report(report, args.json_path)}")
    if args.html_path:
        print(f"HTML: {export_html_report(report, args.html_path)}")
    if args.pdf_path:
        print(f"PDF: {export_pdf_report(report, args.pdf_path)}")
    return 0


def _run_scan(
    args: argparse.Namespace,
    config: ScanConfig,
    selected: list[str],
    password: str | None,
) -> int:
    print(f"Сканирование: {config.network}, порт {config.port}, потоков: {config.max_workers}")
    scanner = NetworkScanner()

    def on_broker_found(broker: DiscoveredBroker) -> None:
        print(
            f"Найден MQTT-брокер: {broker.host}:{broker.port} "
            f"(MQTT {broker.protocol}, CONNACK {broker.reason_code})",
            flush=True,
        )

    scan = scanner.scan(config, on_broker_found=on_broker_found)
    print(f"Проверено адресов: {scan.scanned_hosts} из {scan.total_hosts}; брокеров: {len(scan.brokers)}")
    if scan.cancelled:
        print("Сканирование отменено; анализ найденных целей не выполнялся.", file=sys.stderr)
        return 130

    reports: list[AnalysisReport] = []
    history = JsonHistoryStore(args.history_dir)
    for index, broker in enumerate(scan.brokers, start=1):
        print(f"\n[{index}/{len(scan.brokers)}] Анализ {broker.host}:{broker.port}")
        target = _target_for_host(args, broker.host, password)
        report = _analyze_target(target, selected)
        reports.append(report)
        if not args.no_history:
            print(f"История: {history.save(report)}")

    if args.json_path:
        print(f"JSON: {export_scan_json_report(scan, reports, args.json_path)}")
    if not scan.brokers:
        print("MQTT-брокеры в заданном диапазоне не обнаружены.")
    return 0


def _analyze_target(target: TargetConfig, selected: list[str]) -> AnalysisReport:
    print(f"Цель: {target.host}:{target.port} ({target.transport.value.upper()})")
    print(f"Проверки: {', '.join(selected)}")
    runner = AnalysisRunner(selected)
    report = runner.run(
        target,
        on_check_started=_on_check_started,
        on_check_finished=_on_check_finished,
    )
    _print_summary(report)
    return report


def _parse_checks(value: str | None) -> list[str]:
    if value is None:
        return list(DEFAULT_CHECKS)
    selected = list(dict.fromkeys(item.strip() for item in value.split(",") if item.strip()))
    if not selected:
        raise ValueError("Список проверок пуст")
    unknown = [check_id for check_id in selected if check_id not in CHECKS]
    if unknown:
        raise ValueError(f"Неизвестные проверки: {', '.join(unknown)}")
    return selected


def _read_password(args: argparse.Namespace, parser: argparse.ArgumentParser) -> str | None:
    if not args.ask_password and not args.password_stdin:
        return None
    if not args.username:
        parser.error("для передачи пароля укажите --username")
    if args.ask_password:
        return getpass("Пароль MQTT: ")
    line = sys.stdin.readline()
    if line == "":
        parser.error("пароль не получен из стандартного ввода")
    return line.rstrip("\r\n")


def _print_checks() -> None:
    print("Доступные проверки (TCP-порт и идентификация MQTT выполняются автоматически):")
    for check_id, (title, active) in CHECKS.items():
        mode = "активная" if active else "пассивная"
        print(f"  {check_id:<11} {title} [{mode}]")


def _on_check_started(check_id: str, title: str) -> None:
    print(f"→ {title}", flush=True)


def _on_check_finished(result: CheckResult) -> None:
    status = STATUS_LABELS.get(result.status.value, result.status.value)
    print(f"  [{status}] {result.description}")


def _print_summary(report: AnalysisReport) -> None:
    summary = report_to_dict(report)["summary"]
    score = f"{report.security_score}/100" if report.security_score is not None else "N/A"
    print("\nАнализ завершён")
    print(f"ID отчёта: {report.report_id}")
    print(f"Оценка: {score}")
    print(
        f"Выполнено: {summary['checks_completed']} из {summary['checks_total']}; "
        f"критических: {summary['critical']}; высоких: {summary['high']}; средних: {summary['medium']}"
    )
    if report.cancelled:
        print("Анализ был отменён; итоговая оценка не сформирована.")


if __name__ == "__main__":
    raise SystemExit(main())
