from __future__ import annotations

import socket
import ssl
import threading


class LocalMQTTBroker:
    """Минимальный локальный MQTT-брокер для тестов CONNACK/SUBACK/PUBACK."""

    def __init__(
        self,
        reason_v5: int = 0,
        reason_v311: int = 0,
        suback_code: int | None = None,
        puback_code: int = 0,
        tls_context: ssl.SSLContext | None = None,
        route_messages: bool = True,
        valid_credentials: tuple[str, str] | None = None,
    ) -> None:
        self.reason_v5 = reason_v5
        self.reason_v311 = reason_v311
        self.suback_code = suback_code
        self.puback_code = puback_code
        self.tls_context = tls_context
        self.route_messages = route_messages
        self.valid_credentials = valid_credentials
        self.connection_usernames: list[str | None] = []
        self.subscriptions: list[tuple[int, str]] = []
        self.published: list[tuple[int, str, bytes]] = []
        self._stop = threading.Event()
        self._lock = threading.RLock()
        self._subscribers: dict[socket.socket, tuple[int, str]] = {}
        self._connections: set[socket.socket] = set()
        self._client_threads: list[threading.Thread] = []
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._socket.bind(("127.0.0.1", 0))
        self._socket.listen(16)
        self._socket.settimeout(0.2)
        self.port = self._socket.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def __enter__(self) -> LocalMQTTBroker:
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()

    def close(self) -> None:
        self._stop.set()
        try:
            self._socket.close()
        except OSError:
            pass
        with self._lock:
            connections = list(self._connections)
            threads = list(self._client_threads)
        for connection in connections:
            try:
                connection.close()
            except OSError:
                pass
        self._thread.join(timeout=2)
        for thread in threads:
            thread.join(timeout=1)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                connection, _ = self._socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            thread = threading.Thread(target=self._handle_client, args=(connection,), daemon=True)
            with self._lock:
                self._client_threads.append(thread)
            thread.start()

    def _handle_client(self, connection: socket.socket) -> None:
        protocol_level = 5
        try:
            if self.tls_context is not None:
                connection = self.tls_context.wrap_socket(connection, server_side=True)
            with connection:
                with self._lock:
                    self._connections.add(connection)
                connection.settimeout(0.25)
                while not self._stop.is_set():
                    try:
                        first, payload = self._read_packet(connection)
                    except socket.timeout:
                        continue
                    except (OSError, ValueError):
                        break
                    packet_type = first & 0xF0
                    if packet_type == 0x10:
                        protocol_level = payload[6]
                        username, password = self._parse_connect_credentials(payload, protocol_level)
                        self.connection_usernames.append(username)
                        reason = self.reason_v5 if protocol_level == 5 else self.reason_v311
                        if self.valid_credentials is not None:
                            accepted = (username, password) == self.valid_credentials
                            if not accepted:
                                reason = 135 if protocol_level == 5 else 5
                        body = bytes((0, reason, 0)) if protocol_level == 5 else bytes((0, reason))
                        connection.sendall(bytes((0x20, len(body))) + body)
                        if reason != 0:
                            break
                    elif packet_type == 0x80:
                        if self.suback_code is None:
                            break
                        self._handle_subscribe(connection, protocol_level, payload)
                    elif packet_type == 0x30:
                        self._handle_publish(connection, protocol_level, first, payload)
                    elif packet_type == 0xE0:
                        break
        except (OSError, ValueError):
            pass
        finally:
            with self._lock:
                self._subscribers.pop(connection, None)
                self._connections.discard(connection)

    def _handle_subscribe(self, connection: socket.socket, protocol_level: int, payload: bytes) -> None:
        packet_identifier = payload[:2]
        offset = 2
        if protocol_level == 5:
            property_length, consumed = self._decode_length(payload, offset)
            offset += consumed + property_length
            suback_body = packet_identifier + b"\x00" + bytes((self.suback_code,))
        else:
            suback_body = packet_identifier + bytes((self.suback_code,))
        topic_length = int.from_bytes(payload[offset:offset + 2], "big")
        topic_start = offset + 2
        topic = payload[topic_start:topic_start + topic_length].decode("utf-8")
        self.subscriptions.append((protocol_level, topic))
        if self.suback_code in {0, 1, 2}:
            with self._lock:
                self._subscribers[connection] = (protocol_level, topic)
        connection.sendall(bytes((0x90, len(suback_body))) + suback_body)

    def _handle_publish(
        self,
        connection: socket.socket,
        protocol_level: int,
        first: int,
        payload: bytes,
    ) -> None:
        topic_length = int.from_bytes(payload[:2], "big")
        topic = payload[2:2 + topic_length].decode("utf-8")
        offset = 2 + topic_length
        qos = (first >> 1) & 0x03
        packet_identifier = None
        if qos:
            packet_identifier = payload[offset:offset + 2]
            offset += 2
        if protocol_level == 5:
            property_length, consumed = self._decode_length(payload, offset)
            offset += consumed + property_length
        message_payload = payload[offset:]
        self.published.append((protocol_level, topic, message_payload))

        if qos == 1 and packet_identifier is not None:
            if protocol_level == 5:
                puback_body = packet_identifier + bytes((self.puback_code, 0))
            else:
                puback_body = packet_identifier
            connection.sendall(bytes((0x40, len(puback_body))) + puback_body)
        if self.puback_code == 0 and self.route_messages:
            self._route_message(topic, message_payload)

    def _route_message(self, topic: str, payload: bytes) -> None:
        with self._lock:
            subscribers = list(self._subscribers.items())
        for subscriber, (protocol_level, topic_filter) in subscribers:
            if not self._topic_matches(topic_filter, topic):
                continue
            variable_header = len(topic).to_bytes(2, "big") + topic.encode("utf-8")
            if protocol_level == 5:
                variable_header += b"\x00"
            body = variable_header + payload
            packet = b"\x30" + self._encode_length(len(body)) + body
            try:
                subscriber.sendall(packet)
            except OSError:
                continue

    @staticmethod
    def _topic_matches(topic_filter: str, topic: str) -> bool:
        if topic_filter == "#":
            return True
        if topic_filter.endswith("/#"):
            return topic.startswith(topic_filter[:-1])
        return topic_filter == topic

    def _parse_connect_credentials(
        self,
        payload: bytes,
        protocol_level: int,
    ) -> tuple[str | None, str | None]:
        flags = payload[7]
        offset = 10
        if protocol_level == 5:
            property_length, consumed = self._decode_length(payload, offset)
            offset += consumed + property_length
        _, offset = self._read_utf8(payload, offset)
        if flags & 0x04:
            raise ValueError("Will-сообщения в тестовом брокере не поддерживаются")
        username = None
        password = None
        if flags & 0x80:
            username, offset = self._read_utf8(payload, offset)
        if flags & 0x40:
            password, offset = self._read_utf8(payload, offset)
        return username, password

    @staticmethod
    def _read_utf8(data: bytes, offset: int) -> tuple[str, int]:
        size = int.from_bytes(data[offset:offset + 2], "big")
        start = offset + 2
        return data[start:start + size].decode("utf-8"), start + size

    def _read_packet(self, connection: socket.socket) -> tuple[int, bytes]:
        first = self._recv_exact(connection, 1)[0]
        remaining_length, _ = self._read_length_from_socket(connection)
        return first, self._recv_exact(connection, remaining_length)

    @staticmethod
    def _decode_length(data: bytes, offset: int) -> tuple[int, int]:
        value = 0
        multiplier = 1
        for index in range(4):
            encoded = data[offset + index]
            value += (encoded & 127) * multiplier
            if not encoded & 128:
                return value, index + 1
            multiplier *= 128
        raise ValueError("Некорректная переменная длина MQTT")

    def _read_length_from_socket(self, connection: socket.socket) -> tuple[int, int]:
        data = bytearray()
        for _ in range(4):
            encoded = self._recv_exact(connection, 1)[0]
            data.append(encoded)
            if not encoded & 128:
                return self._decode_length(bytes(data), 0)
        raise ValueError("Некорректная длина MQTT-пакета")

    @staticmethod
    def _encode_length(value: int) -> bytes:
        encoded = bytearray()
        while True:
            digit = value % 128
            value //= 128
            if value:
                digit |= 128
            encoded.append(digit)
            if not value:
                return bytes(encoded)

    @staticmethod
    def _recv_exact(connection: socket.socket, size: int) -> bytes:
        data = bytearray()
        while len(data) < size:
            chunk = connection.recv(size - len(data))
            if not chunk:
                raise ValueError("Неожиданное завершение MQTT-пакета")
            data.extend(chunk)
        return bytes(data)
