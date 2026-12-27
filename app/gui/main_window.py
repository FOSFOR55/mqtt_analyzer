from __future__ import annotations

from datetime import datetime
from pathlib import Path
import re

from PySide6.QtCore import Qt, QThread, QTimer
from PySide6.QtGui import QColor, QFontDatabase
from PySide6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QLayout,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from app.core.profiles import ConnectionProfile, JsonProfileStore
from app.core.scanner import DiscoveredBroker, ScanConfig, ScanReport
from app.core.models import (
    AnalysisReport,
    CheckResult,
    CheckStatus,
    MQTTVersion,
    Severity,
    TargetConfig,
    Transport,
)
from app.gui.comparison_dialog import ComparisonDialog
from app.gui.history_page import HistoryPage
from app.gui.workers import AnalysisWorker, ScanWorker
from app.reporting.compare import compare_reports
from app.reporting.html_report import STATUS_LABELS, export_html_report
from app.reporting.json_report import JsonHistoryStore, export_json_report
from app.reporting.pdf_report import SEVERITY_LABELS, export_pdf_report


COLORS = {
    "background": "#0b1220",
    "sidebar": "#0e1728",
    "card": "#121e31",
    "card_alt": "#17253a",
    "border": "#26364d",
    "text": "#e7eef8",
    "muted": "#8ea2bc",
    "accent": "#22d3ee",
    "accent_dark": "#0e7490",
    "green": "#34d399",
    "red": "#fb7185",
    "orange": "#fbbf24",
    "blue": "#60a5fa",
}


CHECK_TITLES = {
    "port": "Проверка подключения",
    "protocol": "Определение версии MQTT",
    "auth": "Вход без логина и пароля",
    "credentials": "Стандартные пароли",
    "tls": "Защита соединения (TLS)",
    "wildcard": "Доступ ко всем топикам (#)",
    "system": "Служебные топики ($SYS/#)",
    "publish": "Отправка тестового сообщения",
    "acl": "Проверка прав доступа (ACL)",
}
ACTIVE_CHECK_IDS = {"credentials", "publish", "acl"}


class MainWindow(QMainWindow):
    """Главное окно анализа одиночного брокера и обнаружения MQTT в подсети."""

    def __init__(
        self,
        demo_mode: bool = False,
        history_store: JsonHistoryStore | None = None,
        profile_store: JsonProfileStore | None = None,
    ) -> None:
        super().__init__()
        self._demo_mode = demo_mode
        project_directory = Path(__file__).resolve().parents[2]
        self._history_store = history_store or JsonHistoryStore(project_directory / "history")
        self._profile_store = profile_store or JsonProfileStore(project_directory / "profiles.json")
        self._profiles_by_id: dict[str, ConnectionProfile] = {}
        self.setWindowTitle(
            "MQTT Security Analyzer 2.0 — демонстрационный режим"
            if demo_mode
            else "MQTT Security Analyzer 2.0"
        )
        self.resize(1400, 1050)
        self.setMinimumSize(1100, 780)

        self._running = False
        self._current_report: AnalysisReport | None = None
        self._demo_queue: list[CheckResult] = []
        self._visible_results: list[CheckResult] = []
        self._checkboxes: dict[str, QCheckBox] = {}
        self._active_checkboxes: list[QCheckBox] = []
        self._stage_ids: list[str] = []
        self._worker_thread: QThread | None = None
        self._worker: AnalysisWorker | ScanWorker | None = None
        self._scan_report: ScanReport | None = None

        self._demo_timer = QTimer(self)
        self._demo_timer.setInterval(420)
        self._demo_timer.timeout.connect(self._advance_demo)

        self._build_ui()
        self._apply_style()
        self._reset_analysis()

    # ------------------------------------------------------------------ UI

    def _build_ui(self) -> None:
        root = QWidget()
        root.setObjectName("root")
        self.setCentralWidget(root)
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        root_layout.addWidget(self._create_sidebar())

        self.stack = QStackedWidget()
        self.analysis_page = self._create_analysis_page()
        self.results_page = self._create_results_page()
        self.history_page = HistoryPage(self._history_store)
        self.history_page.open_requested.connect(self._open_history_report)
        self.history_page.compare_requested.connect(self._compare_history_reports)
        self.stack.addWidget(self.analysis_page)
        self.stack.addWidget(self.results_page)
        self.stack.addWidget(self.history_page)
        root_layout.addWidget(self.stack, 1)

    def _create_sidebar(self) -> QFrame:
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(220)
        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(18, 26, 18, 22)
        layout.setSpacing(10)

        logo = QLabel("MQTT SECURITY\nANALYZER")
        logo.setObjectName("logo")
        layout.addWidget(logo)

        version = QLabel("ВЕРСИЯ 2.0")
        version.setProperty("role", "caption")
        layout.addWidget(version)
        layout.addSpacing(28)

        self.nav_analysis = QPushButton("Новый анализ")
        self.nav_results = QPushButton("Результаты")
        self.nav_history = QPushButton("История")
        for button in (self.nav_analysis, self.nav_results, self.nav_history):
            button.setObjectName("navButton")
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            layout.addWidget(button)

        nav_group = QButtonGroup(self)
        nav_group.setExclusive(True)
        nav_group.addButton(self.nav_analysis)
        nav_group.addButton(self.nav_results)
        nav_group.addButton(self.nav_history)
        self.nav_analysis.setChecked(True)

        self.nav_analysis.clicked.connect(lambda: self.stack.setCurrentWidget(self.analysis_page))
        self.nav_results.clicked.connect(self._open_results)
        self.nav_history.clicked.connect(self._open_history)

        layout.addStretch()
        return sidebar

    def _create_analysis_page(self) -> QWidget:
        page = QWidget()
        outer = QVBoxLayout(page)
        outer.setContentsMargins(30, 24, 30, 26)
        outer.setSpacing(18)
        outer.addLayout(self._create_header("Новый анализ", "Укажите брокер и выберите нужные проверки"))

        body = QHBoxLayout()
        body.setSpacing(18)
        outer.addLayout(body, 1)

        left_panel = QWidget()
        left_panel_layout = QVBoxLayout(left_panel)
        left_panel_layout.setContentsMargins(0, 0, 0, 0)
        left_panel_layout.setSpacing(16)
        left_scroll = QScrollArea()
        self.left_scroll = left_scroll
        left_scroll.setWidgetResizable(True)
        left_scroll.setFrameShape(QFrame.Shape.NoFrame)
        left_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        left_scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")
        left_content = QWidget()
        self.left_content = left_content
        left_content.setStyleSheet("background: transparent;")
        left_content.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        left_column = QVBoxLayout(left_content)
        left_column.setSizeConstraint(QLayout.SizeConstraint.SetNoConstraint)
        left_column.setContentsMargins(0, 0, 0, 0)
        left_column.setSpacing(16)
        left_scroll.setWidget(left_content)
        left_panel_layout.addWidget(left_scroll, 1)
        body.addWidget(left_panel, 4)

        self.config_card, config_layout = self._create_card("1. Подключение")
        left_column.addWidget(self.config_card)
        self._fill_connection_card(config_layout)

        self.checks_card, checks_layout = self._create_card("2. Проверки")
        left_column.addWidget(self.checks_card, 1)
        self._fill_checks_card(checks_layout)

        actions = QHBoxLayout()
        self.start_button = QPushButton("Запустить анализ")
        self.start_button.setObjectName("accentButton")
        self.start_button.setMinimumHeight(42)
        self.start_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.start_button.clicked.connect(self._start_requested)
        self.cancel_button = QPushButton("Отменить")
        self.cancel_button.setMinimumHeight(42)
        self.cancel_button.clicked.connect(self._cancel_requested)
        self.reset_button = QPushButton("Сбросить")
        self.reset_button.setMinimumHeight(42)
        self.reset_button.clicked.connect(self._reset_analysis)
        actions.addWidget(self.start_button, 2)
        actions.addWidget(self.cancel_button)
        actions.addWidget(self.reset_button)
        left_panel_layout.addLayout(actions)

        right_column = QVBoxLayout()
        right_column.setSpacing(16)
        body.addLayout(right_column, 2)

        status_card, status_layout = self._create_card("Текущий статус")
        right_column.addWidget(status_card)
        self._fill_status_card(status_layout)

        execution_card, execution_layout = self._create_card("Выполнение")
        right_column.addWidget(execution_card, 1)
        self._fill_execution_card(execution_layout)

        return page

    def _create_results_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(30, 24, 30, 26)
        layout.setSpacing(16)

        header = QHBoxLayout()
        titles = QVBoxLayout()
        title = QLabel("Результаты анализа")
        title.setProperty("role", "pageTitle")
        self.results_subtitle = QLabel("Здесь появятся результаты после анализа")
        self.results_subtitle.setProperty("role", "subtitle")
        titles.addWidget(title)
        titles.addWidget(self.results_subtitle)
        header.addLayout(titles)
        header.addStretch()
        self.export_json_button = QPushButton("Экспорт JSON")
        self.export_json_button.clicked.connect(self._export_current_json)
        self.export_html_button = QPushButton("Экспорт HTML")
        self.export_html_button.clicked.connect(self._export_current_html)
        self.export_pdf_button = QPushButton("Экспорт PDF")
        self.export_pdf_button.clicked.connect(self._export_current_pdf)
        header.addWidget(self.export_json_button)
        header.addWidget(self.export_html_button)
        header.addWidget(self.export_pdf_button)
        back = QPushButton("← Новый анализ")
        back.clicked.connect(lambda: self._show_analysis_page())
        header.addWidget(back)
        layout.addLayout(header)

        summary = QFrame()
        summary.setObjectName("resultSummary")
        summary_layout = QHBoxLayout(summary)
        summary_layout.setContentsMargins(22, 16, 22, 16)
        self.results_score = QLabel("— / 100")
        self.results_score.setObjectName("resultScore")
        self.results_risk = QLabel("Нет данных")
        self.results_risk.setProperty("role", "summaryRisk")
        summary_layout.addWidget(self.results_score)
        summary_layout.addSpacing(16)
        summary_layout.addWidget(self.results_risk)
        summary_layout.addStretch()
        self.results_counts = QLabel("Критические: 0    Высокие: 0    Средние: 0")
        self.results_counts.setProperty("role", "subtitle")
        summary_layout.addWidget(self.results_counts)
        layout.addWidget(summary)

        self.results_table = QTableWidget(0, 4)
        self.results_table.setHorizontalHeaderLabels(["Статус", "Проверка", "Критичность", "Результат"])
        self.results_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.results_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.results_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.results_table.setAlternatingRowColors(True)
        self.results_table.verticalHeader().setVisible(False)
        self.results_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.results_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.results_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.results_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.results_table.itemSelectionChanged.connect(self._show_selected_result)
        layout.addWidget(self.results_table, 1)

        details = QHBoxLayout()
        evidence_group = QGroupBox("Подробности")
        evidence_layout = QVBoxLayout(evidence_group)
        self.evidence_text = QTextBrowser()
        self.evidence_text.setPlaceholderText("Выберите проверку, чтобы увидеть подробности")
        evidence_layout.addWidget(self.evidence_text)
        details.addWidget(evidence_group, 1)

        recommendation_group = QGroupBox("Как исправить")
        recommendation_layout = QVBoxLayout(recommendation_group)
        self.recommendation_text = QTextBrowser()
        self.recommendation_text.setPlaceholderText("Здесь появится рекомендация")
        recommendation_layout.addWidget(self.recommendation_text)
        details.addWidget(recommendation_group, 1)
        layout.addLayout(details)

        return page

    def _create_header(self, title_text: str, subtitle_text: str) -> QHBoxLayout:
        header = QHBoxLayout()
        titles = QVBoxLayout()
        title = QLabel(title_text)
        title.setProperty("role", "pageTitle")
        subtitle = QLabel(subtitle_text)
        subtitle.setProperty("role", "subtitle")
        titles.addWidget(title)
        titles.addWidget(subtitle)
        header.addLayout(titles)
        header.addStretch()
        if self._demo_mode:
            demo_badge = QLabel("ДЕМО")
            demo_badge.setObjectName("demoBadge")
            header.addWidget(demo_badge)
        return header

    def _create_card(self, title_text: str) -> tuple[QFrame, QVBoxLayout]:
        card = QFrame()
        card.setObjectName("card")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 18, 20, 20)
        layout.setSpacing(14)
        title = QLabel(title_text)
        title.setProperty("role", "cardTitle")
        layout.addWidget(title)
        return card, layout

    def _fill_connection_card(self, layout: QVBoxLayout) -> None:
        mode_row = QHBoxLayout()
        mode_label = QLabel("Режим работы")
        mode_label.setProperty("role", "fieldLabel")
        mode_row.addWidget(mode_label)
        self.target_mode_input = QComboBox()
        self.target_mode_input.addItems(["Один брокер", "Поиск брокеров в сети"])
        self.target_mode_input.currentIndexChanged.connect(self._on_target_mode_changed)
        mode_row.addWidget(self.target_mode_input, 1)
        layout.addLayout(mode_row)

        self.profile_container = QWidget()
        self.profile_container.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        profile_row = QHBoxLayout(self.profile_container)
        profile_row.setContentsMargins(0, 0, 0, 0)
        profile_row.setSpacing(8)
        profile_label = QLabel("Профиль")
        profile_label.setProperty("role", "fieldLabel")
        profile_row.addWidget(profile_label)
        self.profile_combo = QComboBox()
        self.profile_combo.setToolTip("Сохранённые параметры подключения без пароля")
        self.profile_combo.currentIndexChanged.connect(self._apply_selected_profile)
        profile_row.addWidget(self.profile_combo, 1)
        self.save_profile_button = QPushButton("Сохранить")
        self.save_profile_button.clicked.connect(self._save_profile)
        profile_row.addWidget(self.save_profile_button)
        self.delete_profile_button = QPushButton("Удалить")
        self.delete_profile_button.setObjectName("dangerButton")
        self.delete_profile_button.clicked.connect(self._delete_profile)
        profile_row.addWidget(self.delete_profile_button)
        layout.addWidget(self.profile_container)
        self.profile_note = QLabel("Пароль и разрешение на активные проверки не сохраняются.")
        self.profile_note.setProperty("role", "caption")
        layout.addWidget(self.profile_note)

        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(8)

        self.host_input = QLineEdit("127.0.0.1")
        self.host_input.setPlaceholderText("IP-адрес или имя хоста")
        self.port_input = QSpinBox()
        self.port_input.setRange(1, 65535)
        self.port_input.setValue(1883)
        self.transport_input = QComboBox()
        self.transport_input.addItems(["Без шифрования (MQTT)", "С шифрованием (MQTTS)"])
        self.version_input = QComboBox()
        self.version_input.addItems(["Автоматически", "MQTT 3.1.1", "MQTT 5.0"])
        self.timeout_input = QSpinBox()
        self.timeout_input.setRange(1, 60)
        self.timeout_input.setValue(3)
        self.timeout_input.setSuffix(" с")
        self.tls_port_input = QSpinBox()
        self.tls_port_input.setRange(1, 65535)
        self.tls_port_input.setValue(8883)

        self.host_field_label = self._add_field(grid, "Адрес брокера", self.host_input, 0, 0, 1, 3)
        self._add_field(grid, "Порт", self.port_input, 0, 3)
        self._add_field(grid, "Подключение", self.transport_input, 1, 0)
        self._add_field(grid, "Версия MQTT", self.version_input, 1, 1)
        self._add_field(grid, "Время ожидания", self.timeout_input, 1, 2)
        self._add_field(grid, "TLS-порт", self.tls_port_input, 1, 3)

        self.username_input = QLineEdit()
        self.username_input.setPlaceholderText("Необязательно")
        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.EchoMode.Password)
        self._add_field(grid, "Имя пользователя", self.username_input, 2, 0, 1, 2)
        self._add_field(grid, "Пароль", self.password_input, 2, 2, 1, 2)

        self.ca_file_input = QLineEdit()
        ca_container = QWidget()
        ca_layout = QHBoxLayout(ca_container)
        ca_layout.setContentsMargins(0, 0, 0, 0)
        ca_layout.setSpacing(8)
        ca_layout.addWidget(self.ca_file_input, 1)
        self.ca_browse_button = QPushButton("Выбрать…")
        self.ca_browse_button.clicked.connect(self._choose_ca_file)
        ca_layout.addWidget(self.ca_browse_button)
        self._add_field(grid, "CA-сертификат (необязательно)", ca_container, 3, 0, 1, 4)
        layout.addLayout(grid)

        self.scan_options = QWidget()
        scan_options_layout = QHBoxLayout(self.scan_options)
        scan_options_layout.setContentsMargins(0, 0, 0, 0)
        scan_options_label = QLabel("Число потоков")
        scan_options_label.setProperty("role", "fieldLabel")
        scan_options_layout.addWidget(scan_options_label)
        self.scan_workers_input = QSpinBox()
        self.scan_workers_input.setRange(1, 128)
        self.scan_workers_input.setValue(32)
        self.scan_workers_input.setToolTip("Количество одновременно проверяемых адресов")
        scan_options_layout.addWidget(self.scan_workers_input)
        scan_limit_note = QLabel("До 4096 адресов. Открытый порт дополнительно проверяется по MQTT")
        scan_limit_note.setProperty("role", "caption")
        scan_options_layout.addWidget(scan_limit_note, 1)
        self.scan_options.setVisible(False)
        layout.addWidget(self.scan_options)

        self.active_tests_input = QCheckBox("Разрешить отправку тестовых сообщений и проверку паролей")
        self.active_tests_input.setProperty("role", "activeToggle")
        self.active_tests_input.toggled.connect(self._toggle_active_tests)
        layout.addWidget(self.active_tests_input)
        active_note = QLabel("Эти проверки выполняются только с вашего разрешения.")
        active_note.setProperty("role", "caption")
        active_note.setWordWrap(True)
        layout.addWidget(active_note)
        self._refresh_profiles()

    def _fill_checks_card(self, layout: QVBoxLayout) -> None:
        grid = QGridLayout()
        grid.setHorizontalSpacing(16)
        grid.setVerticalSpacing(12)

        definitions = [
            ("auth", "Пробуем подключиться без логина и пароля", True, False),
            ("credentials", "Пробуем несколько распространённых логинов и паролей", False, True),
            ("tls", "Проверяем шифрование и сертификат сервера", True, False),
            ("wildcard", "Проверяем, разрешена ли подписка на все топики", True, False),
            ("system", "Проверяем доступ к служебной информации брокера", True, False),
            ("publish", "Отправляем сообщение только в отдельный тестовый топик", True, True),
            ("acl", "Проверяем, может ли один клиент получить сообщение другого", True, True),
        ]
        for index, (check_id, description, checked, active) in enumerate(definitions):
            container = QWidget()
            container_layout = QVBoxLayout(container)
            container_layout.setContentsMargins(0, 0, 0, 0)
            container_layout.setSpacing(3)
            checkbox = QCheckBox(CHECK_TITLES[check_id])
            checkbox.setChecked(checked)
            checkbox.toggled.connect(self._update_selected_count)
            checkbox.toggled.connect(self._refresh_stage_list)
            description_label = QLabel(description)
            description_label.setProperty("role", "caption")
            description_label.setWordWrap(True)
            container_layout.addWidget(checkbox)
            container_layout.addWidget(description_label)
            row, column = divmod(index, 2)
            grid.addWidget(container, row, column)
            self._checkboxes[check_id] = checkbox
            if active:
                self._active_checkboxes.append(checkbox)
        layout.addLayout(grid)

        summary_row = QHBoxLayout()
        self.selected_count_label = QLabel()
        self.selected_count_label.setProperty("role", "subtitle")
        summary_row.addWidget(self.selected_count_label)
        summary_row.addStretch()

        credential_limit_label = QLabel("Макс. попыток")
        credential_limit_label.setProperty("role", "caption")
        summary_row.addWidget(credential_limit_label)
        self.credential_limit_input = QSpinBox()
        self.credential_limit_input.setRange(1, 8)
        self.credential_limit_input.setValue(3)
        self.credential_limit_input.setToolTip("Максимальное число стандартных комбинаций за одну проверку")
        summary_row.addWidget(self.credential_limit_input)

        credential_delay_label = QLabel("Пауза")
        credential_delay_label.setProperty("role", "caption")
        summary_row.addWidget(credential_delay_label)
        self.credential_delay_input = QDoubleSpinBox()
        self.credential_delay_input.setRange(0.0, 5.0)
        self.credential_delay_input.setSingleStep(0.25)
        self.credential_delay_input.setValue(0.25)
        self.credential_delay_input.setSuffix(" с")
        self.credential_delay_input.setToolTip("Пауза между попытками; отмена анализа прерывает ожидание")
        summary_row.addWidget(self.credential_delay_input)
        layout.addLayout(summary_row)

        self._checkboxes["credentials"].toggled.connect(self._update_credential_options)
        self._toggle_active_tests(False)

    def _fill_status_card(self, layout: QVBoxLayout) -> None:
        top = QHBoxLayout()
        self.status_badge = QLabel("ГОТОВО")
        top.addWidget(self.status_badge)
        top.addStretch()
        self.analysis_time = QLabel("—")
        self.analysis_time.setProperty("role", "caption")
        top.addWidget(self.analysis_time)
        layout.addLayout(top)

        score_row = QHBoxLayout()
        self.score_label = QLabel("—")
        self.score_label.setObjectName("score")
        score_caption = QLabel("/ 100")
        score_caption.setProperty("role", "scoreCaption")
        score_row.addWidget(self.score_label)
        score_row.addWidget(score_caption)
        score_row.addStretch()
        layout.addLayout(score_row)

        self.risk_label = QLabel("Ожидание запуска")
        self.risk_label.setProperty("role", "risk")
        self.risk_label.setWordWrap(True)
        layout.addWidget(self.risk_label)

        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setFormat("Ожидание")
        layout.addWidget(self.progress)

        counters = QGridLayout()
        self.critical_count = self._add_counter(counters, 0, "Критические", COLORS["red"])
        self.high_count = self._add_counter(counters, 1, "Высокие", COLORS["orange"])
        self.medium_count = self._add_counter(counters, 2, "Средние", COLORS["blue"])
        layout.addLayout(counters)

    def _fill_execution_card(self, layout: QVBoxLayout) -> None:
        self.discovery_title = QLabel("Найденные MQTT-брокеры")
        self.discovery_title.setProperty("role", "cardTitle")
        layout.addWidget(self.discovery_title)
        self.discovery_list = QListWidget()
        self.discovery_list.setSelectionMode(QListWidget.SelectionMode.SingleSelection)
        self.discovery_list.setMaximumHeight(150)
        self.discovery_list.itemSelectionChanged.connect(self._update_discovered_selection)
        self.discovery_list.itemDoubleClicked.connect(lambda _item: self._analyze_discovered())
        layout.addWidget(self.discovery_list)
        self.analyze_discovered_button = QPushButton("Проверить выбранный брокер")
        self.analyze_discovered_button.setObjectName("accentButton")
        self.analyze_discovered_button.setEnabled(False)
        self.analyze_discovered_button.clicked.connect(self._analyze_discovered)
        layout.addWidget(self.analyze_discovered_button)
        self.discovery_title.setVisible(False)
        self.discovery_list.setVisible(False)
        self.analyze_discovered_button.setVisible(False)

        self.stage_list = QListWidget()
        self.stage_list.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.stage_list.setSelectionMode(QListWidget.SelectionMode.NoSelection)
        layout.addWidget(self.stage_list, 1)

        log_title = QLabel("Журнал")
        log_title.setProperty("role", "caption")
        layout.addWidget(log_title)
        self.event_log = QTextBrowser()
        self.event_log.setMaximumHeight(120)
        layout.addWidget(self.event_log)

    def _add_field(
        self,
        grid: QGridLayout,
        label_text: str,
        widget: QWidget,
        row: int,
        column: int,
        row_span: int = 1,
        column_span: int = 1,
    ) -> QLabel:
        field_widget = QWidget()
        field_widget.setFixedHeight(64)
        field_widget.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        widget.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        field = QVBoxLayout(field_widget)
        field.setContentsMargins(0, 0, 0, 0)
        field.setSpacing(5)
        label = QLabel(label_text)
        label.setProperty("role", "fieldLabel")
        field.addWidget(label)
        field.addWidget(widget)
        grid.addWidget(field_widget, row, column, row_span, column_span)
        grid.setRowMinimumHeight(row, 64)
        return label

    def _add_counter(self, grid: QGridLayout, column: int, title: str, color: str) -> QLabel:
        value = QLabel("0")
        value.setAlignment(Qt.AlignmentFlag.AlignCenter)
        value.setStyleSheet(f"font-size: 24px; font-weight: 700; color: {color}; background: transparent;")
        caption = QLabel(title)
        caption.setAlignment(Qt.AlignmentFlag.AlignCenter)
        caption.setProperty("role", "caption")
        grid.addWidget(value, 0, column)
        grid.addWidget(caption, 1, column)
        return value

    # ---------------------------------------------------------- Real analysis

    def _is_scan_mode(self) -> bool:
        return self.target_mode_input.currentIndex() == 1

    def _on_target_mode_changed(self, _index: int = 0) -> None:
        if not hasattr(self, "discovery_list"):
            return
        scanning = self._is_scan_mode()
        self.host_field_label.setText("Подсеть или IP-адрес" if scanning else "Адрес брокера")
        self.host_input.setPlaceholderText("Например, 192.168.1.0/24" if scanning else "IP-адрес или имя брокера")
        self.scan_options.setVisible(scanning)
        self.discovery_title.setVisible(scanning)
        self.discovery_list.setVisible(scanning)
        self.analyze_discovered_button.setVisible(scanning)
        self.stage_list.setVisible(not scanning)
        self.profile_container.setVisible(not scanning)
        self.profile_note.setVisible(not scanning)
        self.profile_combo.setEnabled(not scanning)
        self.save_profile_button.setEnabled(not scanning)
        self.delete_profile_button.setEnabled(
            not scanning and self.profile_combo.currentData() in self._profiles_by_id
        )
        self.start_button.setText("Найти брокеры" if scanning else "Запустить анализ")
        self._update_discovered_selection()

    def _build_scan_config(self) -> ScanConfig:
        config = ScanConfig(
            network=self.host_input.text().strip(),
            port=self.port_input.value(),
            transport=Transport.PLAINTEXT if self.transport_input.currentIndex() == 0 else Transport.TLS,
            mqtt_version=[MQTTVersion.AUTO, MQTTVersion.V3_1_1, MQTTVersion.V5][self.version_input.currentIndex()],
            timeout_seconds=float(self.timeout_input.value()),
            max_workers=self.scan_workers_input.value(),
            ca_file=self.ca_file_input.text().strip() or None,
        )
        config.validate()
        return config

    def _start_requested(self) -> None:
        if self._is_scan_mode():
            if self._demo_mode:
                self._start_demo_scan()
            else:
                self._start_scan()
        elif self._demo_mode:
            self._start_demo()
        else:
            self._start_analysis()

    def _cancel_requested(self) -> None:
        if self._demo_mode:
            self._cancel_demo()
        else:
            self._cancel_analysis()

    def _refresh_profiles(self, selected_profile_id: str | None = None) -> None:
        requested_id = (
            self.profile_combo.currentData() if selected_profile_id is None else selected_profile_id
        )
        try:
            profiles = self._profile_store.list_profiles()
        except (OSError, ValueError, KeyError, TypeError) as exc:
            profiles = []
            QMessageBox.warning(self, "Профили подключений", f"Не удалось загрузить профили:\n{exc}")
        self._profiles_by_id = {profile.profile_id: profile for profile in profiles}

        was_blocked = self.profile_combo.blockSignals(True)
        self.profile_combo.clear()
        self.profile_combo.addItem("— Выбрать профиль —", None)
        for profile in profiles:
            self.profile_combo.addItem(profile.name, profile.profile_id)
        index = self.profile_combo.findData(requested_id) if requested_id else 0
        self.profile_combo.setCurrentIndex(max(0, index))
        self.profile_combo.blockSignals(was_blocked)
        self.delete_profile_button.setEnabled(
            bool(requested_id and index > 0) and not self._is_scan_mode()
        )

    def _apply_selected_profile(self) -> None:
        profile = self._profiles_by_id.get(self.profile_combo.currentData())
        self.delete_profile_button.setEnabled(profile is not None)
        if profile is None:
            return
        self.target_mode_input.setCurrentIndex(0)
        self.host_input.setText(profile.host)
        self.port_input.setValue(profile.port)
        self.transport_input.setCurrentIndex(1 if profile.transport == Transport.TLS else 0)
        versions = [MQTTVersion.AUTO, MQTTVersion.V3_1_1, MQTTVersion.V5]
        self.version_input.setCurrentIndex(versions.index(profile.mqtt_version))
        self.timeout_input.setValue(round(profile.timeout_seconds))
        self.tls_port_input.setValue(profile.tls_port)
        self.username_input.setText(profile.username or "")
        self.ca_file_input.setText(profile.ca_file or "")
        self.password_input.clear()
        self.active_tests_input.setChecked(False)

    def _save_profile(self) -> None:
        if self._is_scan_mode():
            QMessageBox.information(self, "Профиль подключения", "Переключитесь в режим одиночного брокера.")
            return
        try:
            target = self._build_target_config()
        except ValueError as exc:
            QMessageBox.warning(self, "Профиль подключения", str(exc))
            return
        current = self._profiles_by_id.get(self.profile_combo.currentData())
        suggested_name = current.name if current else target.host
        name, accepted = QInputDialog.getText(
            self,
            "Сохранение профиля",
            "Название профиля:",
            QLineEdit.EchoMode.Normal,
            suggested_name,
        )
        if not accepted:
            return
        try:
            profile = ConnectionProfile.from_target(
                name,
                target,
                profile_id=current.profile_id if current else None,
            )
            self._profile_store.save(profile)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Профиль подключения", f"Не удалось сохранить профиль:\n{exc}")
            return
        self._refresh_profiles(profile.profile_id)
        self.event_log.append(f"Профиль «{profile.name}» сохранён без пароля")

    def _delete_profile(self) -> None:
        profile = self._profiles_by_id.get(self.profile_combo.currentData())
        if profile is None:
            return
        answer = QMessageBox.question(
            self,
            "Удаление профиля",
            f"Удалить профиль «{profile.name}»? Отчёты и история анализов не изменятся.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            self._profile_store.delete(profile.profile_id)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            QMessageBox.warning(self, "Профиль подключения", f"Не удалось удалить профиль:\n{exc}")
            return
        self._refresh_profiles("")
        self.event_log.append(f"Профиль «{profile.name}» удалён")

    def _choose_ca_file(self) -> None:
        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Выбор CA-сертификата",
            "",
            "Сертификаты (*.pem *.crt *.cer);;Все файлы (*)",
        )
        if filename:
            self.ca_file_input.setText(filename)

    def _build_target_config(self) -> TargetConfig:
        versions = [MQTTVersion.AUTO, MQTTVersion.V3_1_1, MQTTVersion.V5]
        target = TargetConfig(
            host=self.host_input.text().strip(),
            port=self.port_input.value(),
            transport=Transport.PLAINTEXT if self.transport_input.currentIndex() == 0 else Transport.TLS,
            mqtt_version=versions[self.version_input.currentIndex()],
            timeout_seconds=float(self.timeout_input.value()),
            username=self.username_input.text() or None,
            password=self.password_input.text() or None,
            ca_file=self.ca_file_input.text().strip() or None,
            tls_port=self.tls_port_input.value(),
            allow_active_tests=self.active_tests_input.isChecked(),
            credential_attempt_limit=self.credential_limit_input.value(),
            credential_attempt_delay_seconds=self.credential_delay_input.value(),
        )
        target.validate()
        return target

    def _start_analysis(self) -> None:
        if self._running:
            return
        if self._is_scan_mode():
            self._start_scan()
            return
        try:
            target = self._build_target_config()
        except ValueError as exc:
            QMessageBox.warning(self, "Некорректные параметры", str(exc))
            return

        selected = self._selected_check_ids()
        if not selected:
            QMessageBox.information(self, "Нет проверок", "Выберите хотя бы одну доступную проверку.")
            return

        self._current_report = None
        self.export_json_button.setEnabled(False)
        self.export_html_button.setEnabled(False)
        self.export_pdf_button.setEnabled(False)
        self._visible_results.clear()
        self._stage_ids = ["port", "protocol", *selected]
        self._update_results_table()
        self._set_running(True)
        self._refresh_stage_list()
        self.score_label.setText("—")
        self.risk_label.setText("Идёт проверка брокера")
        self._set_badge("АНАЛИЗ", COLORS["accent"])
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setFormat("%p%")
        self.analysis_time.setText(datetime.now().strftime("%H:%M:%S"))
        self.event_log.setPlainText(f"Подключаемся к {target.host}:{target.port}")

        thread = QThread(self)
        worker = AnalysisWorker(target, selected)
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        worker.check_started.connect(self._on_check_started)
        worker.check_finished.connect(self._on_check_finished)
        worker.finished.connect(self._on_analysis_finished)
        worker.failed.connect(self._on_analysis_failed)
        worker.finished.connect(thread.quit)
        worker.failed.connect(thread.quit)
        thread.finished.connect(worker.deleteLater)
        thread.finished.connect(thread.deleteLater)
        thread.finished.connect(self._on_worker_thread_finished)
        self._worker_thread = thread
        self._worker = worker
        thread.start()

    def _start_scan(self) -> None:
        if self._running:
            return
        try:
            config = self._build_scan_config()
        except ValueError as exc:
            QMessageBox.warning(self, "Некорректные параметры", str(exc))
            return

        self._current_report = None
        self._scan_report = None
        self.export_json_button.setEnabled(False)
        self.export_html_button.setEnabled(False)
        self.export_pdf_button.setEnabled(False)
        self._visible_results.clear()
        self._stage_ids.clear()
        self.discovery_list.clear()
        self._update_results_table()
        self._set_running(True)
        self.score_label.setText("—")
        self.risk_label.setText(f"Ищем брокеры: {config.network}")
        self._set_badge("ПОИСК", COLORS["accent"])
        total_hosts = len(config.hosts())
        self.progress.setRange(0, max(1, total_hosts))
        self.progress.setValue(0)
        self.progress.setFormat("%v / %m адресов")
        self.analysis_time.setText(datetime.now().strftime("%H:%M:%S"))
        self.event_log.setPlainText(
            f"Сканируем {config.network}, порт {config.port}\n"
            f"Одновременно проверяем адресов: {config.max_workers}"
        )

        thread = QThread(self)
        worker = ScanWorker(config)
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        worker.progress.connect(self._on_scan_progress)
        worker.broker_found.connect(self._on_broker_found)
        worker.finished.connect(self._on_scan_finished)
        worker.failed.connect(self._on_analysis_failed)
        worker.finished.connect(thread.quit)
        worker.failed.connect(thread.quit)
        thread.finished.connect(worker.deleteLater)
        thread.finished.connect(thread.deleteLater)
        thread.finished.connect(self._on_worker_thread_finished)
        self._worker_thread = thread
        self._worker = worker
        thread.start()

    def _on_scan_progress(self, completed: int, total: int) -> None:
        self.progress.setRange(0, max(1, total))
        self.progress.setValue(completed)
        self.risk_label.setText(
            f"Проверено адресов: {completed} из {total} • Найдено брокеров: {self.discovery_list.count()}"
        )

    def _on_broker_found(self, broker: DiscoveredBroker) -> None:
        item = QListWidgetItem(f"{broker.host}:{broker.port}  •  MQTT {broker.protocol}")
        item.setToolTip(f"CONNACK Reason Code: {broker.reason_code}")
        item.setData(Qt.ItemDataRole.UserRole, broker.host)
        item.setData(Qt.ItemDataRole.UserRole + 1, broker.port)
        self.discovery_list.addItem(item)
        if self.discovery_list.count() == 1:
            self.discovery_list.setCurrentItem(item)
        self.event_log.append(f"Найден брокер: {broker.host}:{broker.port} (MQTT {broker.protocol})")

    def _on_scan_finished(self, report: ScanReport) -> None:
        self._scan_report = report
        self._set_running(False)
        self.score_label.setText("N/A")
        self.progress.setRange(0, max(1, report.total_hosts))
        self.progress.setValue(report.scanned_hosts)
        if report.cancelled:
            self._set_badge("ОТМЕНЕНО", COLORS["orange"])
            self.risk_label.setText(f"Сканирование отменено; найдено брокеров: {len(report.brokers)}")
            self.progress.setFormat("Отменено")
        else:
            self._set_badge("ПОИСК ЗАВЕРШЁН", COLORS["green"])
            self.risk_label.setText(f"Найдено MQTT-брокеров: {len(report.brokers)}")
            self.progress.setFormat("Сканирование завершено")
        if report.brokers:
            self.discovery_list.setCurrentRow(0)
        else:
            self.event_log.append("В этом диапазоне MQTT-брокеры не найдены")
        self._update_discovered_selection()
        self.event_log.append(
            f"Сканирование завершено: {report.scanned_hosts} из {report.total_hosts} адресов; "
            f"найдено: {len(report.brokers)}"
        )

    def _update_discovered_selection(self) -> None:
        if not hasattr(self, "analyze_discovered_button"):
            return
        self.analyze_discovered_button.setEnabled(
            not self._running and self.discovery_list.currentItem() is not None
        )

    def _analyze_discovered(self) -> None:
        if self._running:
            return
        item = self.discovery_list.currentItem()
        if item is None:
            QMessageBox.information(self, "Брокер не выбран", "Выберите найденный MQTT-брокер.")
            return
        host = item.data(Qt.ItemDataRole.UserRole)
        port = item.data(Qt.ItemDataRole.UserRole + 1)
        self.target_mode_input.setCurrentIndex(0)
        self.host_input.setText(str(host))
        self.port_input.setValue(int(port))
        self._start_requested()

    def _cancel_analysis(self) -> None:
        if not self._running or self._worker is None:
            return
        self._worker.cancel()
        self.cancel_button.setEnabled(False)
        self._set_badge("ОТМЕНА", COLORS["orange"])
        operation = "сканирования" if isinstance(self._worker, ScanWorker) else "анализа"
        self.risk_label.setText("Отменяем… Ждём завершения текущего подключения")
        self.event_log.append(f"Запрошена отмена {operation}")

    def _on_check_started(self, check_id: str, title: str) -> None:
        self.event_log.append(f"Выполняется: {title}")

    def _on_check_finished(self, result: CheckResult) -> None:
        self._visible_results.append(result)
        total = max(1, len(self._stage_ids))
        self.progress.setValue(min(100, round(len(self._visible_results) / total * 100)))
        status = STATUS_LABELS.get(result.status.value, result.status.value)
        self.event_log.append(f"{CHECK_TITLES.get(result.check_id, result.title)}: {status}")
        self._refresh_stage_list()
        self._update_results_table()

    def _on_analysis_finished(self, report: AnalysisReport) -> None:
        self._present_report(report, "Новый анализ")
        try:
            self._history_store.save(report)
        except OSError as exc:
            self.event_log.append(f"Не удалось сохранить отчёт в истории: {exc}")
            QMessageBox.warning(self, "История", f"Анализ завершён, но отчёт не сохранён:\n{exc}")
        else:
            self.history_page.refresh()
            self.event_log.append("Отчёт автоматически сохранён в истории")
        self.event_log.append("Анализ завершён")

    def _present_report(self, report: AnalysisReport, source_label: str) -> None:
        self._current_report = report
        self._visible_results = list(report.results)
        self._set_running(False)
        self.export_json_button.setEnabled(True)
        self.export_html_button.setEnabled(True)
        self.export_pdf_button.setEnabled(True)
        self._refresh_stage_list()
        self._update_results_table()
        self.progress.setRange(0, 100)

        score = report.security_score
        self.results_score.setText(f"{score} / 100" if score is not None else "N/A")
        problem_statuses = {CheckStatus.FAIL, CheckStatus.WARNING}
        critical = sum(
            result.severity == Severity.CRITICAL and result.status in problem_statuses
            for result in report.results
        )
        high = sum(
            result.severity == Severity.HIGH and result.status in problem_statuses
            for result in report.results
        )
        medium = sum(
            result.severity == Severity.MEDIUM and result.status in problem_statuses
            for result in report.results
        )
        self.critical_count.setText(str(critical))
        self.high_count.setText(str(high))
        self.medium_count.setText(str(medium))
        self.results_counts.setText(f"Критические: {critical}    Высокие: {high}    Средние: {medium}")

        if report.cancelled:
            self.score_label.setText("N/A")
            risk, color = "Анализ отменён, оценка не рассчитана", COLORS["orange"]
            self._set_badge("ОТМЕНЕНО", color)
            self.progress.setFormat("Отменено")
        elif score is None:
            self.score_label.setText("N/A")
            risk, color = "Не удалось подключиться или подтвердить MQTT", COLORS["muted"]
            self._set_badge("НЕТ ДАННЫХ", color)
            self.progress.setFormat("Завершено без оценки")
        else:
            self.score_label.setText(str(score))
            if score >= 80:
                risk, color = "Низкий риск по итогам проверки", COLORS["green"]
            elif score >= 60:
                risk, color = "Средний риск по итогам проверки", COLORS["orange"]
            elif score >= 40:
                risk, color = "Высокий риск по итогам проверки", COLORS["orange"]
            else:
                risk, color = "Критический риск", COLORS["red"]
            self._set_badge("ЗАВЕРШЕНО", COLORS["green"])
            self.progress.setValue(100)
            self.progress.setFormat("Готово — %p%")

        self.risk_label.setText(risk)
        self.results_risk.setText(risk)
        self.results_risk.setStyleSheet(
            f"color: {color}; font-size: 18px; font-weight: 650; background: transparent;"
        )
        self.results_subtitle.setText(
            f"{source_label} • {report.target}:{report.port} • "
            f"проверок выполнено: {report.completed_checks} из {len(report.results)}"
        )

    def _open_history(self) -> None:
        self.history_page.refresh()
        self.stack.setCurrentWidget(self.history_page)

    def _open_history_report(self, report_id: str) -> None:
        try:
            report = self._history_store.load(report_id)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            QMessageBox.warning(self, "Открытие отчёта", f"Не удалось загрузить отчёт:\n{exc}")
            return
        self._stage_ids = [result.check_id for result in report.results]
        self._present_report(report, "Отчёт из истории")
        self.nav_results.setChecked(True)
        self.stack.setCurrentWidget(self.results_page)
        if self._visible_results:
            self.results_table.selectRow(0)

    def _compare_history_reports(self, first_id: str, second_id: str) -> None:
        try:
            reports = [self._history_store.load(first_id), self._history_store.load(second_id)]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            QMessageBox.warning(self, "Сравнение отчётов", f"Не удалось загрузить отчёты:\n{exc}")
            return
        old_report, new_report = sorted(reports, key=lambda report: report.started_at)
        dialog = ComparisonDialog(compare_reports(old_report, new_report), self)
        dialog.exec()

    def _export_current_json(self) -> None:
        self._export_current_report("json")

    def _export_current_html(self) -> None:
        self._export_current_report("html")

    def _export_current_pdf(self) -> None:
        self._export_current_report("pdf")

    def _export_current_report(self, report_format: str) -> None:
        report = self._current_report
        if report is None:
            QMessageBox.information(self, "Экспорт", "Сначала выполните анализ или откройте отчёт из истории.")
            return

        safe_target = re.sub(r"[^A-Za-z0-9._-]+", "_", report.target).strip("._-") or "target"
        filename = f"mqtt_report_{safe_target}_{report.started_at:%Y%m%d_%H%M%S}.{report_format}"
        directory = Path(__file__).resolve().parents[2] / "exports"
        try:
            directory.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            QMessageBox.warning(self, "Экспорт", f"Не удалось создать каталог экспорта:\n{exc}")
            return
        formats = {
            "json": ("JSON-отчёты (*.json)", export_json_report),
            "html": ("HTML-отчёты (*.html)", export_html_report),
            "pdf": ("PDF-отчёты (*.pdf)", export_pdf_report),
        }
        file_filter, exporter = formats[report_format]
        selected, _ = QFileDialog.getSaveFileName(
            self,
            f"Экспорт {report_format.upper()}-отчёта",
            str(directory / filename),
            file_filter,
        )
        if not selected:
            return
        path = Path(selected)
        if not path.suffix:
            path = path.with_suffix(f".{report_format}")
        try:
            exporter(report, path)
        except OSError as exc:
            QMessageBox.warning(self, "Экспорт", f"Не удалось сохранить отчёт:\n{exc}")
            return
        QMessageBox.information(self, "Экспорт", f"Отчёт сохранён:\n{path}")

    def _on_analysis_failed(self, message: str) -> None:
        self._set_running(False)
        self.score_label.setText("N/A")
        self.risk_label.setText("Не удалось завершить проверку")
        self._set_badge("ОШИБКА", COLORS["red"])
        self.progress.setFormat("Ошибка")
        self.event_log.append(message)

    def _on_worker_thread_finished(self) -> None:
        self._worker = None
        self._worker_thread = None

    def closeEvent(self, event) -> None:
        if self._worker_thread is not None and self._worker_thread.isRunning():
            if self._worker is not None:
                self._worker.cancel()
            self._worker_thread.quit()
            self._worker_thread.wait(5000)
            if self._worker_thread.isRunning():
                event.ignore()
                self.event_log.append("Ожидание завершения сетевой операции перед выходом")
                return
        event.accept()

    # -------------------------------------------------------------- Demo

    def _start_demo_scan(self) -> None:
        if self._running:
            return
        try:
            config = self._build_scan_config()
        except ValueError as exc:
            QMessageBox.warning(self, "Некорректные параметры", str(exc))
            return
        hosts = config.hosts()
        selected_hosts = hosts[:2]
        now = datetime.now()
        report = ScanReport(
            network=config.network,
            port=config.port,
            started_at=now,
            finished_at=now,
            total_hosts=len(hosts),
            scanned_hosts=len(hosts),
            brokers=[
                DiscoveredBroker(host=host, port=config.port, protocol="5.0", reason_code=0)
                for host in selected_hosts
            ],
        )
        self._reset_analysis()
        self.event_log.setPlainText(f"[демо] Сканирование {config.network} без сетевых подключений")
        for broker in report.brokers:
            self._on_broker_found(broker)
        self._on_scan_finished(report)
        self.event_log.append("[демо] Список брокеров сформирован из демонстрационных данных")

    def _start_demo(self) -> None:
        if self._running:
            return
        if not self.host_input.text().strip():
            QMessageBox.warning(self, "Не указан адрес", "Введите адрес MQTT-брокера.")
            return

        selected = self._selected_check_ids()
        if not selected:
            QMessageBox.information(self, "Нет проверок", "Выберите хотя бы одну доступную проверку.")
            return

        self._current_report = None
        self.export_json_button.setEnabled(False)
        self.export_html_button.setEnabled(False)
        self.export_pdf_button.setEnabled(False)
        self._visible_results.clear()
        self._stage_ids = list(selected)
        self._demo_queue = [self._demo_result(check_id) for check_id in selected]
        self._update_results_table()
        self._set_running(True)
        self._refresh_stage_list()
        self.score_label.setText("—")
        self.risk_label.setText("Выполняется демонстрационный анализ")
        self._set_badge("АНАЛИЗ", COLORS["accent"])
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setFormat("%p%")
        self.analysis_time.setText(datetime.now().strftime("%H:%M:%S"))
        self.event_log.append(f"\n[демо] Запуск для {self.host_input.text().strip()}:{self.port_input.value()}")
        self._demo_timer.start()

    def _advance_demo(self) -> None:
        if not self._demo_queue:
            self._finish_demo()
            return

        result = self._demo_queue.pop(0)
        self._visible_results.append(result)
        completed = len(self._visible_results)
        total = completed + len(self._demo_queue)
        self.progress.setValue(round(completed / total * 100))
        status = STATUS_LABELS.get(result.status.value, result.status.value)
        self.event_log.append(f"[демо] {result.title}: {status}")
        self._refresh_stage_list()
        self._update_results_table()

        if not self._demo_queue:
            self._finish_demo()

    def _finish_demo(self) -> None:
        self._demo_timer.stop()
        score = max(0, 100 - sum(result.score_penalty for result in self._visible_results))
        target = self._build_target_config()
        report = AnalysisReport(
            target=target.host,
            port=target.port,
            started_at=datetime.now(),
            transport=target.transport,
            mqtt_version=target.mqtt_version,
            results=list(self._visible_results),
            finished_at=datetime.now(),
            security_score=score,
            accessible=True,
            is_mqtt=True,
        )
        self._present_report(report, "Демонстрационный отчёт")
        self.event_log.append(f"[демо] Анализ завершён. Оценка: {score}/100")

    def _cancel_demo(self) -> None:
        if not self._running:
            return
        self._demo_timer.stop()
        self._demo_queue.clear()
        self._set_running(False)
        self._set_badge("ОТМЕНЕНО", COLORS["orange"])
        self.risk_label.setText("Анализ отменён пользователем")
        self.progress.setFormat("Отменено")
        self.event_log.append("[демо] Анализ отменён")
        self._refresh_stage_list()

    def _reset_analysis(self) -> None:
        self._demo_timer.stop()
        self._demo_queue.clear()
        self._current_report = None
        self._scan_report = None
        self.discovery_list.clear()
        self._visible_results.clear()
        self._stage_ids.clear()
        self._set_running(False)
        self.export_json_button.setEnabled(False)
        self.export_html_button.setEnabled(False)
        self.export_pdf_button.setEnabled(False)
        self.score_label.setText("—")
        self.risk_label.setText("Ожидание запуска")
        self._set_badge("ГОТОВО", COLORS["blue"])
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setFormat("Ожидание")
        self.analysis_time.setText("—")
        self.critical_count.setText("0")
        self.high_count.setText("0")
        self.medium_count.setText("0")
        self.results_score.setText("— / 100")
        self.results_risk.setText("Нет данных")
        self.results_counts.setText("Критические: 0    Высокие: 0    Средние: 0")
        self.results_subtitle.setText("Здесь появятся результаты после анализа")
        self.evidence_text.clear()
        self.recommendation_text.clear()
        self._update_selected_count()
        self._refresh_stage_list()
        self._update_results_table()

    def _set_running(self, running: bool) -> None:
        self._running = running
        self.config_card.setEnabled(not running)
        self.checks_card.setEnabled(not running)
        self.start_button.setEnabled(not running)
        self.cancel_button.setEnabled(running)
        self.reset_button.setEnabled(not running)
        if not running:
            self._on_target_mode_changed()
        self._update_discovered_selection()

    def _demo_result(self, check_id: str) -> CheckResult:
        common = {"check_id": check_id, "title": CHECK_TITLES[check_id]}
        if check_id == "auth":
            return CheckResult(
                **common,
                category="Authentication",
                status=CheckStatus.FAIL,
                severity=Severity.CRITICAL,
                score_penalty=40,
                description="Анонимное подключение разрешено",
                evidence="Демонстрационные данные: CONNACK = Success (0) без имени пользователя и пароля.",
                recommendation="Включить обязательную аутентификацию и проверить ACL для всех учётных записей.",
            )
        if check_id == "credentials":
            return CheckResult(
                **common,
                category="Authentication",
                status=CheckStatus.FAIL,
                severity=Severity.CRITICAL,
                score_penalty=35,
                description="Подтверждены стандартные учётные данные",
                evidence="Демонстрационные данные: учётная запись admin со стандартным паролем принята брокером.",
                recommendation="Заменить стандартный пароль на уникальный и ограничить права учётной записи.",
            )
        if check_id == "tls":
            encrypted = self.transport_input.currentIndex() == 1
            if encrypted:
                return CheckResult(
                    **common,
                    category="Transport",
                    status=CheckStatus.PASS,
                    description="TLS-соединение и сертификат прошли демонстрационную проверку",
                    evidence="Демонстрационные данные: TLS 1.3; имя хоста совпадает; сертификат действителен.",
                    recommendation="Сохранять проверку цепочки и имени хоста; отслеживать срок действия сертификата.",
                )
            return CheckResult(
                **common,
                category="Transport",
                status=CheckStatus.WARNING,
                severity=Severity.HIGH,
                score_penalty=10,
                description="Выбран незашифрованный канал MQTT",
                evidence="Демонстрационные данные: основной порт 1883 использует MQTT без TLS.",
                recommendation="Настроить MQTTS и ограничить незашифрованный listener, если он не нужен в изолированной сети.",
            )
        if check_id == "wildcard":
            return CheckResult(
                **common,
                category="ACL",
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                score_penalty=5,
                description="Брокер принял подписку на #; доступ к сообщениям этим не подтверждён",
                evidence="Демонстрационные данные: SUBACK для # содержит Granted QoS 0, а не код отказа.",
                recommendation="Проверить фактическую доставку отдельной ACL-проверкой; при необходимости запретить глобальные подписки.",
            )
        if check_id == "system":
            return CheckResult(
                **common,
                category="ACL",
                status=CheckStatus.WARNING,
                severity=Severity.MEDIUM,
                score_penalty=10,
                description="Брокер принял подписку на $SYS/#",
                evidence="Демонстрационные данные: получен положительный SUBACK; содержимое служебных топиков не анализировалось.",
                recommendation="Ограничить доступ к $SYS для обычных клиентов и проверить фактическую доставку сообщений.",
            )
        if check_id == "publish":
            return CheckResult(
                **common,
                category="ACL",
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                score_penalty=20,
                description="Публикация в служебный тестовый топик принята",
                evidence="Демонстрационные данные: PUBLISH в mqtt-analyzer/<uuid>/test выполнен без ошибки.",
                recommendation="Разделить права на публикацию и подписку; разрешать каждому клиенту только необходимые топики.",
            )
        return CheckResult(
            **common,
            category="ACL",
            status=CheckStatus.FAIL,
            severity=Severity.HIGH,
            score_penalty=0,
            description="Второй клиент получил тестовое сообщение",
            evidence="Демонстрационные данные: сообщение, опубликованное клиентом B, получено клиентом A в тестовом топике.",
            recommendation="Проверить сквозные ACL: положительный SUBACK должен сопровождаться реальным ограничением доставки.",
        )

    # -------------------------------------------------------------- State

    def _selected_check_ids(self) -> list[str]:
        return [
            check_id
            for check_id, checkbox in self._checkboxes.items()
            if checkbox.isChecked()
            and (check_id not in ACTIVE_CHECK_IDS or self.active_tests_input.isChecked())
        ]

    def _toggle_active_tests(self, enabled: bool) -> None:
        for checkbox in self._active_checkboxes:
            checkbox.setEnabled(enabled)
        self._update_credential_options()
        self._update_selected_count()
        self._refresh_stage_list()

    def _update_credential_options(self) -> None:
        if not hasattr(self, "credential_limit_input"):
            return
        enabled = self.active_tests_input.isChecked() and self._checkboxes["credentials"].isChecked()
        self.credential_limit_input.setEnabled(enabled)
        self.credential_delay_input.setEnabled(enabled)

    def _update_selected_count(self) -> None:
        if not hasattr(self, "selected_count_label"):
            return
        selected = len(self._selected_check_ids())
        active = sum(self._checkboxes[key].isChecked() for key in ("credentials", "publish", "acl"))
        note = f"Выбрано проверок: {selected}"
        if active and not self.active_tests_input.isChecked():
            note += " • активные пока отключены"
        self.selected_count_label.setText(note)

    def _refresh_stage_list(self) -> None:
        if not hasattr(self, "stage_list"):
            return
        self.stage_list.clear()
        selected = self._stage_ids or self._selected_check_ids()
        if not selected:
            QListWidgetItem("Выберите проверки для анализа", self.stage_list)
            return

        results_by_id = {result.check_id: result for result in self._visible_results}
        for check_id in selected:
            result = results_by_id.get(check_id)
            if result is None:
                prefix = "…" if self._running else "○"
                text = f"{prefix}  {CHECK_TITLES[check_id]}"
            else:
                symbols = {
                    CheckStatus.PASS: "✓",
                    CheckStatus.FAIL: "×",
                    CheckStatus.WARNING: "!",
                    CheckStatus.UNKNOWN: "?",
                    CheckStatus.SKIPPED: "—",
                    CheckStatus.ERROR: "!",
                }
                text = f"{symbols[result.status]}  {CHECK_TITLES[check_id]}"
            item = QListWidgetItem(text)
            if result is not None:
                item.setForeground(QColor(self._status_color(result.status)))
            self.stage_list.addItem(item)

    def _update_results_table(self) -> None:
        if not hasattr(self, "results_table"):
            return
        self.results_table.setRowCount(len(self._visible_results))
        for row, result in enumerate(self._visible_results):
            values = [
                STATUS_LABELS.get(result.status.value, result.status.value),
                CHECK_TITLES.get(result.check_id, result.title),
                SEVERITY_LABELS.get(result.severity.value, result.severity.value),
                result.description,
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column == 0:
                    item.setForeground(QColor(self._status_color(result.status)))
                self.results_table.setItem(row, column, item)
        self.results_table.resizeRowsToContents()

    def _show_selected_result(self) -> None:
        row = self.results_table.currentRow()
        if row < 0 or row >= len(self._visible_results):
            return
        result = self._visible_results[row]
        self.evidence_text.setPlainText(result.evidence or "Дополнительных подробностей нет")
        self.recommendation_text.setPlainText(result.recommendation or "Дополнительных действий не требуется")

    def _open_results(self) -> None:
        self.stack.setCurrentWidget(self.results_page)
        if self._visible_results:
            self.results_table.selectRow(0)

    def _show_analysis_page(self) -> None:
        self.stack.setCurrentWidget(self.analysis_page)
        self.nav_analysis.setChecked(True)

    def _set_badge(self, text: str, color: str) -> None:
        self.status_badge.setText(text)
        self.status_badge.setStyleSheet(
            f"color: {color}; border: 1px solid {color}; border-radius: 5px; "
            "padding: 4px 8px; font-size: 11px; font-weight: 700; background: transparent;"
        )

    @staticmethod
    def _status_color(status: CheckStatus) -> str:
        return {
            CheckStatus.PASS: COLORS["green"],
            CheckStatus.FAIL: COLORS["red"],
            CheckStatus.WARNING: COLORS["orange"],
            CheckStatus.UNKNOWN: COLORS["muted"],
            CheckStatus.SKIPPED: COLORS["muted"],
            CheckStatus.ERROR: COLORS["red"],
        }[status]

    # -------------------------------------------------------------- Style

    def _apply_style(self) -> None:
        font_path = Path(__file__).resolve().parents[2] / "assets" / "fonts" / "DejaVuSans.ttf"
        if font_path.exists():
            QFontDatabase.addApplicationFont(str(font_path))
        self.setStyleSheet(
            f"""
            * {{ font-family: "DejaVu Sans"; font-size: 13px; color: {COLORS['text']}; }}
            QMainWindow, QDialog, QWidget#root, QStackedWidget, QStackedWidget > QWidget {{ background: {COLORS['background']}; }}
            QFrame#sidebar {{ background: {COLORS['sidebar']}; border-right: 1px solid {COLORS['border']}; }}
            QLabel {{ background: transparent; }}
            QLabel#logo {{ font-size: 20px; line-height: 1.15; font-weight: 800; color: {COLORS['accent']}; }}
            QLabel[role="pageTitle"] {{ font-size: 27px; font-weight: 700; }}
            QLabel[role="subtitle"] {{ color: {COLORS['muted']}; font-size: 13px; }}
            QLabel[role="cardTitle"] {{ font-size: 16px; font-weight: 650; }}
            QLabel[role="caption"] {{ color: {COLORS['muted']}; font-size: 11px; }}
            QLabel[role="fieldLabel"] {{ color: {COLORS['muted']}; font-size: 12px; }}
            QLabel[role="noticeTitle"] {{ color: {COLORS['accent']}; font-weight: 650; }}
            QLabel[role="risk"] {{ font-size: 16px; font-weight: 600; }}
            QLabel#score {{ font-size: 54px; font-weight: 750; color: {COLORS['accent']}; }}
            QLabel[role="scoreCaption"] {{ color: {COLORS['muted']}; font-size: 18px; padding-top: 20px; }}
            QLabel#resultScore {{ font-size: 28px; font-weight: 750; color: {COLORS['accent']}; }}
            QLabel#demoBadge {{ color: {COLORS['orange']}; border: 1px solid {COLORS['orange']}; border-radius: 5px; padding: 5px 9px; font-size: 10px; font-weight: 700; }}
            QFrame#card {{ background: {COLORS['card']}; border: 1px solid {COLORS['border']}; border-radius: 12px; }}
            QFrame#sidebarNotice {{ background: {COLORS['card']}; border: 1px solid {COLORS['border']}; border-radius: 8px; }}
            QFrame#resultSummary {{ background: {COLORS['card']}; border: 1px solid {COLORS['border']}; border-radius: 10px; }}
            QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox {{ background: {COLORS['background']}; border: 1px solid {COLORS['border']}; border-radius: 6px; min-height: 36px; padding: 0 10px; selection-background-color: {COLORS['accent_dark']}; }}
            QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus {{ border: 1px solid {COLORS['accent']}; }}
            QComboBox::drop-down {{ border: none; width: 26px; }}
            QComboBox QAbstractItemView {{ background: {COLORS['card_alt']}; border: 1px solid {COLORS['border']}; selection-background-color: {COLORS['accent_dark']}; }}
            QPushButton {{ background: {COLORS['card_alt']}; border: 1px solid {COLORS['border']}; border-radius: 6px; padding: 8px 14px; }}
            QPushButton:hover {{ border-color: {COLORS['accent']}; }}
            QPushButton:pressed {{ background: {COLORS['accent_dark']}; }}
            QPushButton:disabled {{ color: #52647c; background: #101a2a; border-color: #1e2b3d; }}
            QPushButton#accentButton {{ background: {COLORS['accent_dark']}; border: 1px solid {COLORS['accent']}; color: white; font-weight: 650; }}
            QPushButton#dangerButton {{ color: {COLORS['red']}; border-color: #7f3b4b; }}
            QPushButton#dangerButton:hover {{ background: #3b1d2a; border-color: {COLORS['red']}; }}
            QPushButton#accentButton:disabled, QPushButton#dangerButton:disabled {{ color: #52647c; background: #101a2a; border-color: #1e2b3d; }}
            QPushButton#navButton {{ text-align: left; padding: 11px 14px; background: transparent; border: none; color: {COLORS['muted']}; }}
            QPushButton#navButton:hover {{ color: {COLORS['text']}; background: {COLORS['card']}; }}
            QPushButton#navButton:checked {{ color: {COLORS['accent']}; background: {COLORS['card_alt']}; border-left: 3px solid {COLORS['accent']}; }}
            QCheckBox {{ spacing: 8px; font-weight: 550; }}
            QCheckBox::indicator {{ width: 17px; height: 17px; border: 1px solid #52647c; border-radius: 4px; background: {COLORS['background']}; }}
            QCheckBox::indicator:checked {{ background: {COLORS['accent_dark']}; border-color: {COLORS['accent']}; }}
            QCheckBox::indicator:disabled {{ background: #101a2a; border-color: #344760; }}
            QCheckBox:disabled {{ color: #52647c; }}
            QProgressBar {{ background: {COLORS['background']}; border: 1px solid {COLORS['border']}; border-radius: 6px; min-height: 20px; text-align: center; color: {COLORS['muted']}; }}
            QProgressBar::chunk {{ background: {COLORS['accent_dark']}; border-radius: 5px; }}
            QListWidget, QTextBrowser, QPlainTextEdit, QTableWidget {{ background: {COLORS['background']}; border: 1px solid {COLORS['border']}; border-radius: 7px; outline: none; }}
            QListWidget {{ padding: 5px; }}
            QListWidget::item {{ padding: 7px; }}
            QTextBrowser {{ padding: 8px; color: {COLORS['muted']}; }}
            QTableWidget {{ gridline-color: {COLORS['border']}; alternate-background-color: #101a2a; selection-background-color: {COLORS['accent_dark']}; }}
            QHeaderView::section {{ background: {COLORS['card_alt']}; color: {COLORS['muted']}; border: none; border-bottom: 1px solid {COLORS['border']}; padding: 9px; font-weight: 600; }}
            QGroupBox {{ border: 1px solid {COLORS['border']}; border-radius: 8px; margin-top: 12px; padding-top: 10px; font-weight: 600; }}
            QGroupBox::title {{ subcontrol-origin: margin; left: 12px; padding: 0 5px; color: {COLORS['muted']}; }}
            QScrollBar:vertical {{ background: {COLORS['background']}; width: 10px; }}
            QScrollBar::handle:vertical {{ background: #344760; border-radius: 5px; min-height: 30px; }}
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
            """
        )
