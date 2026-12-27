"""Интеграционные проверки CLI без внешних сетевых целей."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import socket
import tempfile
from unittest.mock import patch

from app.reporting.json_report import JsonHistoryStore
from cli import main
from tests.local_broker import LocalMQTTBroker


def run_cli(arguments: list[str]) -> tuple[int, str]:
    output = io.StringIO()
    with redirect_stdout(output):
        exit_code = main(arguments)
    return exit_code, output.getvalue()


def run_cli_error(arguments: list[str]) -> tuple[int, str]:
    errors = io.StringIO()
    try:
        with redirect_stderr(errors):
            main(arguments)
    except SystemExit as exc:
        assert exc.code == 2
    else:
        raise AssertionError(f"Ожидался код 2 для аргументов: {arguments}")
    return 2, errors.getvalue()


def check_list_and_validation() -> None:
    exit_code, output = run_cli(["--list-checks"])
    assert exit_code == 0
    assert "credentials" in output
    assert "acl" in output
    assert "активная" in output
    errors = io.StringIO()
    try:
        with redirect_stderr(errors):
            main(["127.0.0.1", "--checks", "unknown"])
    except SystemExit as exc:
        assert exc.code == 2
    else:
        raise AssertionError("Неизвестная проверка должна завершать CLI с кодом 2")
    assert "Неизвестные проверки" in errors.getvalue()


def check_analysis_history_and_exports() -> None:
    with tempfile.TemporaryDirectory() as directory, LocalMQTTBroker(
        reason_v5=0, reason_v311=0, suback_code=0
    ) as broker:
        root = Path(directory)
        json_path = root / "exports" / "report.json"
        html_path = root / "exports" / "report.html"
        pdf_path = root / "exports" / "report.pdf"
        history_dir = root / "history"
        exit_code, output = run_cli(
            [
                "127.0.0.1",
                "--port",
                str(broker.port),
                "--timeout",
                "1",
                "--checks",
                "auth,wildcard",
                "--json",
                str(json_path),
                "--html",
                str(html_path),
                "--pdf",
                str(pdf_path),
                "--history-dir",
                str(history_dir),
            ]
        )
        assert exit_code == 0
        assert "Оценка: 55/100" in output
        assert json_path.exists()
        assert html_path.exists()
        assert pdf_path.read_bytes().startswith(b"%PDF-")
        entries = JsonHistoryStore(history_dir).list_entries()
        assert len(entries) == 1
        assert entries[0].security_score == 55
        assert entries[0].checks_total == 4
        data = json.loads(json_path.read_text(encoding="utf-8"))
        assert data["schema_version"] == "2.0"
        assert [item["check_id"] for item in data["results"]] == ["port", "protocol", "auth", "wildcard"]
        assert "<!doctype html>" in html_path.read_text(encoding="utf-8")


def check_active_permission() -> None:
    with tempfile.TemporaryDirectory() as directory, LocalMQTTBroker(
        reason_v5=0, reason_v311=0, puback_code=0
    ) as broker:
        common = [
            "127.0.0.1",
            "--port",
            str(broker.port),
            "--timeout",
            "1",
            "--checks",
            "publish",
            "--no-history",
        ]
        exit_code, output = run_cli(common)
        assert exit_code == 0
        assert "Оценка: N/A" in output
        assert "активные проверки" in output.lower()
        report_path = Path(directory) / "active.json"
        exit_code, output = run_cli(
            [*common[:-1], "--allow-active-tests", "--json", str(report_path)]
        )
        assert exit_code == 0
        assert "Оценка: 80/100" in output
        data = json.loads(report_path.read_text(encoding="utf-8"))
        assert data["results"][-1]["status"] == "FAIL"
        assert broker.published


def check_password_stdin_and_secrets() -> None:
    secret = "test-password"
    with tempfile.TemporaryDirectory() as directory, LocalMQTTBroker(
        reason_v5=0,
        reason_v311=0,
        valid_credentials=("user", secret),
    ) as broker:
        root = Path(directory)
        report_path = root / "authenticated.json"
        pdf_path = root / "authenticated.pdf"
        arguments = [
            "127.0.0.1",
            "--port",
            str(broker.port),
            "--timeout",
            "1",
            "--checks",
            "auth",
            "--username",
            "user",
            "--password-stdin",
            "--json",
            str(report_path),
            "--pdf",
            str(pdf_path),
            "--history-dir",
            str(root / "history"),
        ]
        with patch("sys.stdin", io.StringIO(secret + "\n")):
            exit_code, output = run_cli(arguments)
        assert exit_code == 0
        assert "Оценка: 100/100" in output
        assert secret not in output
        assert secret not in report_path.read_text(encoding="utf-8")
        assert secret.encode() not in pdf_path.read_bytes()
        history_text = "\n".join(
            path.read_text(encoding="utf-8") for path in (root / "history").glob("*.json")
        )
        assert secret not in history_text


def check_target_alias() -> None:
    with LocalMQTTBroker(reason_v5=0, reason_v311=0) as broker:
        exit_code, output = run_cli(
            [
                "--target",
                "127.0.0.1",
                "--port",
                str(broker.port),
                "--timeout",
                "1",
                "--checks",
                "auth",
                "--no-history",
            ]
        )
    assert exit_code == 0
    assert "Цель: 127.0.0.1" in output
    assert "Оценка: 60/100" in output


def check_scan_and_combined_json() -> None:
    with tempfile.TemporaryDirectory() as directory, LocalMQTTBroker(
        reason_v5=0, reason_v311=0
    ) as broker:
        root = Path(directory)
        json_path = root / "scan.json"
        history_dir = root / "history"
        exit_code, output = run_cli(
            [
                "--scan",
                "127.0.0.1/32",
                "--port",
                str(broker.port),
                "--workers",
                "2",
                "--timeout",
                "1",
                "--checks",
                "auth",
                "--json",
                str(json_path),
                "--history-dir",
                str(history_dir),
            ]
        )
        assert exit_code == 0
        assert "Найден MQTT-брокер: 127.0.0.1" in output
        assert "брокеров: 1" in output
        data = json.loads(json_path.read_text(encoding="utf-8"))
        assert data["schema_version"] == "2.0"
        assert data["report_type"] == "network_scan"
        assert data["network"] == "127.0.0.1/32"
        assert data["summary"] == {
            "hosts_total": 1,
            "hosts_scanned": 1,
            "brokers_found": 1,
            "reports_completed": 1,
        }
        assert data["brokers"][0]["host"] == "127.0.0.1"
        assert data["reports"][0]["security_score"] == 60
        assert len(JsonHistoryStore(history_dir).list_entries()) == 1


def check_empty_scan_and_validation() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as temporary:
        temporary.bind(("127.0.0.1", 0))
        port = temporary.getsockname()[1]
    with tempfile.TemporaryDirectory() as directory:
        json_path = Path(directory) / "empty_scan.json"
        exit_code, output = run_cli(
            [
                "-s",
                "127.0.0.1/32",
                "-p",
                str(port),
                "--timeout",
                "0.2",
                "--no-history",
                "--json",
                str(json_path),
            ]
        )
        assert exit_code == 0
        assert "не обнаружены" in output
        data = json.loads(json_path.read_text(encoding="utf-8"))
        assert data["summary"]["brokers_found"] == 0
        assert data["reports"] == []

    invalid_arguments = [
        [],
        ["--target", "127.0.0.1", "127.0.0.2"],
        ["--scan", "127.0.0.1/32", "--target", "127.0.0.1"],
        ["--scan", "invalid"],
        ["--scan", "::1/128"],
        ["--scan", "10.0.0.0/19"],
        ["--scan", "127.0.0.1/32", "--workers", "0"],
        ["--scan", "127.0.0.1/32", "--html", "scan.html"],
    ]
    for arguments in invalid_arguments:
        exit_code, error = run_cli_error(arguments)
        assert exit_code == 2
        assert "mqtt-analyzer" in error


def main_cli_checks() -> None:
    checks = [
        check_list_and_validation,
        check_target_alias,
        check_analysis_history_and_exports,
        check_scan_and_combined_json,
        check_empty_scan_and_validation,
        check_active_permission,
        check_password_stdin_and_secrets,
    ]
    for check in checks:
        check()
        print(f"OK: {check.__name__}")


if __name__ == "__main__":
    main_cli_checks()
