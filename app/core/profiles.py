from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from uuid import uuid4

from app.core.models import MQTTVersion, TargetConfig, Transport


PROFILE_SCHEMA_VERSION = "1.0"


@dataclass(frozen=True, slots=True)
class ConnectionProfile:
    """Сохраняемые параметры подключения без пароля и разрешения активных проверок."""

    name: str
    host: str
    port: int = 1883
    transport: Transport = Transport.PLAINTEXT
    mqtt_version: MQTTVersion = MQTTVersion.AUTO
    timeout_seconds: float = 3.0
    username: str | None = None
    ca_file: str | None = None
    tls_port: int = 8883
    profile_id: str = field(default_factory=lambda: uuid4().hex)

    @classmethod
    def from_target(
        cls,
        name: str,
        target: TargetConfig,
        profile_id: str | None = None,
    ) -> ConnectionProfile:
        profile = cls(
            profile_id=profile_id or uuid4().hex,
            name=name.strip(),
            host=target.host,
            port=target.port,
            transport=target.transport,
            mqtt_version=target.mqtt_version,
            timeout_seconds=target.timeout_seconds,
            username=target.username,
            ca_file=target.ca_file,
            tls_port=target.tls_port,
        )
        profile.validate()
        return profile

    def to_target(
        self,
        *,
        password: str | None = None,
        allow_active_tests: bool = False,
    ) -> TargetConfig:
        return TargetConfig(
            host=self.host,
            port=self.port,
            transport=self.transport,
            mqtt_version=self.mqtt_version,
            timeout_seconds=self.timeout_seconds,
            username=self.username,
            password=password,
            ca_file=self.ca_file,
            tls_port=self.tls_port,
            allow_active_tests=allow_active_tests,
        )

    def validate(self) -> None:
        if not self.name.strip():
            raise ValueError("Не указано имя профиля")
        self.to_target().validate()

    def to_dict(self) -> dict:
        # Белый список полей намеренно не содержит пароль и разрешение активных проверок.
        return {
            "profile_id": self.profile_id,
            "name": self.name,
            "host": self.host,
            "port": self.port,
            "transport": self.transport.value,
            "mqtt_version": self.mqtt_version.value,
            "timeout_seconds": self.timeout_seconds,
            "username": self.username,
            "ca_file": self.ca_file,
            "tls_port": self.tls_port,
        }

    @classmethod
    def from_dict(cls, data: dict) -> ConnectionProfile:
        profile = cls(
            profile_id=str(data["profile_id"]),
            name=str(data["name"]),
            host=str(data["host"]),
            port=int(data["port"]),
            transport=Transport(data.get("transport", "mqtt")),
            mqtt_version=MQTTVersion(data.get("mqtt_version", "auto")),
            timeout_seconds=float(data.get("timeout_seconds", 3.0)),
            username=str(data["username"]) if data.get("username") is not None else None,
            ca_file=str(data["ca_file"]) if data.get("ca_file") is not None else None,
            tls_port=int(data.get("tls_port", 8883)),
        )
        profile.validate()
        return profile


class JsonProfileStore:
    def __init__(self, filename: str | Path) -> None:
        self.path = Path(filename)

    def list_profiles(self) -> list[ConnectionProfile]:
        if not self.path.exists():
            return []
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"Файл профилей повреждён: {exc}") from exc
        if not isinstance(data, dict) or data.get("schema_version") != PROFILE_SCHEMA_VERSION:
            raise ValueError("Неподдерживаемая версия файла профилей")
        raw_profiles = data.get("profiles")
        if not isinstance(raw_profiles, list):
            raise ValueError("В файле профилей отсутствует список profiles")
        profiles = [ConnectionProfile.from_dict(item) for item in raw_profiles]
        return sorted(profiles, key=lambda profile: profile.name.casefold())

    def save(self, profile: ConnectionProfile) -> None:
        profile.validate()
        profiles = self.list_profiles()
        if any(
            item.profile_id != profile.profile_id and item.name.casefold() == profile.name.casefold()
            for item in profiles
        ):
            raise ValueError("Профиль с таким именем уже существует")
        profiles = [item for item in profiles if item.profile_id != profile.profile_id]
        profiles.append(profile)
        self._write(profiles)

    def delete(self, profile_id: str) -> bool:
        profiles = self.list_profiles()
        remaining = [profile for profile in profiles if profile.profile_id != profile_id]
        if len(remaining) == len(profiles):
            return False
        self._write(remaining)
        return True

    def _write(self, profiles: list[ConnectionProfile]) -> None:
        ordered = sorted(profiles, key=lambda profile: profile.name.casefold())
        content = json.dumps(
            {
                "schema_version": PROFILE_SCHEMA_VERSION,
                "profiles": [profile.to_dict() for profile in ordered],
            },
            ensure_ascii=False,
            indent=2,
        )
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(self.path.suffix + ".tmp")
        temporary.write_text(content, encoding="utf-8")
        temporary.replace(self.path)
