from __future__ import annotations

import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time


PROJECT_DIR = Path(__file__).resolve().parents[1]


def find_mosquitto() -> Path | None:
    configured = os.environ.get("MOSQUITTO_BINARY")
    if configured:
        path = Path(configured)
        return path if path.is_file() else None
    bundled = PROJECT_DIR / "tools" / "mosquitto" / "runtime" / "mosquitto.exe"
    if bundled.is_file():
        return bundled
    executable = shutil.which("mosquitto")
    return Path(executable) if executable else None


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as temporary:
        temporary.bind(("127.0.0.1", 0))
        return int(temporary.getsockname()[1])


class MosquittoBroker:
    """Временный Mosquitto на loopback; все файлы и процессы удаляются после теста."""

    def __init__(self) -> None:
        binary = find_mosquitto()
        if binary is None:
            raise FileNotFoundError(
                "Mosquitto не найден. Установите его или задайте MOSQUITTO_BINARY."
            )
        self.binary = binary
        runtime_root = PROJECT_DIR / ".test-runtime"
        runtime_root.mkdir(parents=True, exist_ok=True)
        self._temporary = tempfile.TemporaryDirectory(prefix="mosquitto-", dir=runtime_root)
        self.directory = Path(self._temporary.name)
        self.port = free_port()
        self.process: subprocess.Popen | None = None
        self._log_handle = None
        self.log_path = self.directory / "mosquitto.log"

    def __enter__(self) -> MosquittoBroker:
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()

    def start(self, config: str) -> None:
        if self.process is not None:
            raise RuntimeError("Брокер уже запущен")
        config_path = self.directory / "mosquitto.conf"
        config_path.write_text(
            "persistence false\nlog_dest stdout\nlog_type error\nlog_type warning\n"
            "log_type notice\nconnection_messages true\n" + config,
            encoding="utf-8",
        )
        self._log_handle = self.log_path.open("w", encoding="utf-8")
        creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        try:
            self.process = subprocess.Popen(
                [str(self.binary), "-c", str(config_path)],
                cwd=self.binary.parent,
                stdout=self._log_handle,
                stderr=subprocess.STDOUT,
                creationflags=creationflags,
            )
        except Exception:
            self._log_handle.close()
            self._log_handle = None
            raise
        self._wait_until_ready()

    def create_password_file(self, entries: list[tuple[str, str]]) -> Path:
        executable_name = "mosquitto_passwd.exe" if os.name == "nt" else "mosquitto_passwd"
        utility = self.binary.with_name(executable_name)
        if not utility.is_file():
            found = shutil.which("mosquitto_passwd")
            if not found:
                raise FileNotFoundError("mosquitto_passwd не найден")
            utility = Path(found)
        path = self.directory / "passwords.txt"
        for index, (username, password) in enumerate(entries):
            command = [str(utility)]
            if index == 0:
                command.append("-c")
            command.extend(["-b", str(path), username, password])
            result = subprocess.run(
                command,
                cwd=self.binary.parent,
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode != 0:
                raise RuntimeError(f"Не удалось создать password_file: {result.stderr.strip()}")
        return path

    def close(self) -> None:
        if self.process is not None:
            if self.process.poll() is None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=5)
            self.process = None
        if self._log_handle is not None:
            self._log_handle.close()
            self._log_handle = None
        self._temporary.cleanup()

    def _wait_until_ready(self) -> None:
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            assert self.process is not None
            if self.process.poll() is not None:
                self._log_handle.flush()
                log = self.log_path.read_text(encoding="utf-8", errors="replace")
                raise RuntimeError(f"Mosquitto завершился при запуске:\n{log}")
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                    return
            except OSError:
                time.sleep(0.05)
        raise TimeoutError(f"Mosquitto не открыл порт {self.port} за 8 секунд")
