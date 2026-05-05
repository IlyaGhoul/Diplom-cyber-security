import logging
import math
import os
import socket
import sys
import threading
import json
from datetime import datetime, timedelta
from pathlib import Path

import requests
from PyQt6 import QtCore, QtGui, QtWidgets

from loginui import Ui_MainWindow

DEFAULT_API_BASE = "https://api.cybattack.ru"
WINDOW_WIDTH = 1080
WINDOW_HEIGHT = 700
STATUS_MESSAGE_DURATION_MS = 6000
SHOW_DEMO_SCENARIOS = False

SCENARIO_DEFINITIONS = (
    {
        "key": "404_burst",
        "label": "Всплеск 404",
        "description": "Серия обращений к несуществующим страницам.",
        "tone": "warning",
    },
    {
        "key": "path_scan",
        "label": "Сканирование путей",
        "description": "Проверка /admin, /.env, phpMyAdmin и служебных URL.",
        "tone": "danger",
    },
    {
        "key": "traffic_surge",
        "label": "Всплеск запросов",
        "description": "Резкий рост запросов от одного источника.",
        "tone": "accent",
    },
    {
        "key": "service_probe",
        "label": "Проверка сервисов",
        "description": "Попытки проверить интерфейсы входа и служебные адреса.",
        "tone": "violet",
    },
)


def get_runtime_path(*parts: str) -> Path:
    base_dir = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base_dir.joinpath(*parts)


def load_env_file(path: Path) -> None:
    if not path.exists():
        return

    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue

        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def configure_environment() -> None:
    script_dir = Path(__file__).resolve().parent
    load_env_file(script_dir / ".env")
    load_env_file(script_dir.parent / ".env")


def get_api_base() -> str:
    return os.environ.get("CYBER_VIS_API_BASE", DEFAULT_API_BASE).rstrip("/")


configure_environment()

LOG_HANDLER = (
    logging.StreamHandler(sys.stdout)
    if sys.stdout is not None
    else logging.NullHandler()
)

logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s - %(levelname)s - %(message)s",
    handlers=[LOG_HANDLER],
)
logger = logging.getLogger(__name__)


class SignalPreviewWidget(QtWidgets.QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.phase = 0
        self.setMinimumHeight(272)
        self.setAttribute(QtCore.Qt.WidgetAttribute.WA_TranslucentBackground)

        self.animation_timer = QtCore.QTimer(self)
        self.animation_timer.timeout.connect(self.advance_phase)
        self.animation_timer.start(55)

    def advance_phase(self) -> None:
        self.phase = (self.phase + 3) % 360
        self.update()

    def paintEvent(self, event) -> None:
        painter = QtGui.QPainter(self)
        painter.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        rect = QtCore.QRectF(self.rect()).adjusted(6, 6, -6, -6)

        panel_gradient = QtGui.QLinearGradient(rect.topLeft(), rect.bottomRight())
        panel_gradient.setColorAt(0.0, QtGui.QColor(11, 22, 46, 240))
        panel_gradient.setColorAt(1.0, QtGui.QColor(7, 14, 28, 215))
        painter.setPen(QtGui.QPen(QtGui.QColor(116, 164, 255, 42), 1))
        painter.setBrush(panel_gradient)
        painter.drawRoundedRect(rect, 30, 30)

        center = QtCore.QPointF(rect.center().x() - 8, rect.center().y() - 2)
        base_radius = min(rect.width(), rect.height()) * 0.26

        painter.setBrush(QtCore.Qt.BrushStyle.NoBrush)
        for index in range(4):
            ring_radius = base_radius * (0.48 + index * 0.2)
            ring_rect = QtCore.QRectF(
                center.x() - ring_radius,
                center.y() - ring_radius,
                ring_radius * 2,
                ring_radius * 2,
            )
            painter.setPen(QtGui.QPen(QtGui.QColor(118, 174, 255, 60 - index * 10), 1.4))
            painter.drawEllipse(ring_rect)

        cross_pen = QtGui.QPen(QtGui.QColor(118, 174, 255, 42), 1)
        painter.setPen(cross_pen)
        painter.drawLine(
            QtCore.QPointF(center.x() - base_radius * 1.1, center.y()),
            QtCore.QPointF(center.x() + base_radius * 1.1, center.y()),
        )
        painter.drawLine(
            QtCore.QPointF(center.x(), center.y() - base_radius * 1.1),
            QtCore.QPointF(center.x(), center.y() + base_radius * 1.1),
        )

        pulse_points = [
            (0.44, 30, QtGui.QColor(77, 226, 177)),
            (0.66, 118, QtGui.QColor(117, 206, 255)),
            (0.58, 218, QtGui.QColor(255, 110, 136)),
            (0.82, 302, QtGui.QColor(255, 196, 87)),
        ]
        painter.setPen(QtCore.Qt.PenStyle.NoPen)
        for idx, (distance, angle, color) in enumerate(pulse_points):
            radians = math.radians(angle + self.phase * (0.7 + idx * 0.04))
            pulse = 1.0 + 0.16 * math.sin(math.radians(self.phase * 2 + idx * 54))
            x = center.x() + math.cos(radians) * base_radius * distance
            y = center.y() + math.sin(radians) * base_radius * distance
            glow_radius = 10.0 * pulse
            dot_radius = 4.3 * pulse

            glow_color = QtGui.QColor(color)
            glow_color.setAlpha(52)
            painter.setBrush(glow_color)
            painter.drawEllipse(
                QtCore.QRectF(x - glow_radius, y - glow_radius, glow_radius * 2, glow_radius * 2)
            )

            painter.setBrush(color)
            painter.drawEllipse(
                QtCore.QRectF(x - dot_radius, y - dot_radius, dot_radius * 2, dot_radius * 2)
            )

        line_pen = QtGui.QPen(QtGui.QColor(84, 222, 255, 168), 2)
        painter.setPen(line_pen)
        chart_left = rect.left() + 24
        chart_bottom = rect.bottom() - 54
        chart_width = rect.width() - 48
        step_width = chart_width / 8
        previous_point = None
        for step in range(9):
            x = chart_left + step * step_width
            y = chart_bottom - math.sin(math.radians(step * 32 + self.phase * 1.6)) * 17
            point = QtCore.QPointF(x, y)
            if previous_point is not None:
                painter.drawLine(previous_point, point)
            previous_point = point

        core_color = QtGui.QColor(84, 222, 255, 86)
        painter.setBrush(core_color)
        painter.setPen(QtCore.Qt.PenStyle.NoPen)
        painter.drawEllipse(QtCore.QRectF(center.x() - 14, center.y() - 14, 28, 28))
        painter.setBrush(QtGui.QColor(120, 233, 255, 220))
        painter.drawEllipse(QtCore.QRectF(center.x() - 5, center.y() - 5, 10, 10))

        painter.setPen(QtGui.QPen(QtGui.QColor(155, 198, 255, 215), 1))
        painter.setBrush(QtCore.Qt.BrushStyle.NoBrush)
        painter.drawRoundedRect(rect.adjusted(18, 18, -18, -18), 26, 26)


class SimpleAuthSender(QtWidgets.QMainWindow, Ui_MainWindow):
    def __init__(self):
        super().__init__()
        self.setupUi(self)
        self.api_base = get_api_base()
        self.statusLabel = None
        self.statusFrame = None
        self.scenarioButtons = []
        self.defaultScenarioTexts = {}

        self.configure_window()
        self.build_visual_layout()
        self.apply_styles()
        self.populate_defaults()
        self.bind_actions()
        self.set_status_message("Приложение готово к работе.", "idle")

        logger.info("Инициализация desktop-клиента завершена")

    def configure_window(self) -> None:
        self.resize(WINDOW_WIDTH, WINDOW_HEIGHT)
        self.setFixedSize(WINDOW_WIDTH, WINDOW_HEIGHT)
        self.setWindowTitle("Cyber Vis Desktop")
        self.centralwidget.setAttribute(QtCore.Qt.WidgetAttribute.WA_StyledBackground, True)
        self.menubar.hide()
        self.statusbar.hide()

    def build_visual_layout(self) -> None:
        main_layout = QtWidgets.QHBoxLayout(self.centralwidget)
        main_layout.setContentsMargins(34, 30, 34, 30)
        main_layout.setSpacing(24)

        art_panel = QtWidgets.QFrame(self.centralwidget)
        art_panel.setObjectName("artPanel")
        art_panel.setFixedWidth(390)
        art_panel.setAttribute(QtCore.Qt.WidgetAttribute.WA_StyledBackground, True)

        auth_panel = QtWidgets.QFrame(self.centralwidget)
        auth_panel.setObjectName("authPanel")
        auth_panel.setAttribute(QtCore.Qt.WidgetAttribute.WA_StyledBackground, True)

        main_layout.addWidget(art_panel)
        main_layout.addWidget(auth_panel, 1)

        self.apply_shadow(art_panel, QtGui.QColor(16, 36, 82, 72), 34, 0, 18)
        self.apply_shadow(auth_panel, QtGui.QColor(16, 36, 82, 72), 38, 0, 22)

        art_layout = QtWidgets.QVBoxLayout(art_panel)
        art_layout.setContentsMargins(28, 28, 28, 28)
        art_layout.setSpacing(20)

        art_badge = QtWidgets.QLabel("CYBER VIS / DESKTOP", art_panel)
        art_badge.setObjectName("artBadge")

        art_title = QtWidgets.QLabel("Локальный клиент\nи демонстрационные сценарии", art_panel)
        art_title.setObjectName("artTitle")
        art_title.setText("Локальный клиент\nотправки событий")

        preview = SignalPreviewWidget(art_panel)
        preview.setObjectName("signalPreview")
        preview.setSizePolicy(
            QtWidgets.QSizePolicy.Policy.Expanding,
            QtWidgets.QSizePolicy.Policy.Expanding,
        )

        endpoint_frame = QtWidgets.QFrame(art_panel)
        endpoint_frame.setObjectName("endpointFrame")
        endpoint_frame.setMinimumHeight(112)
        endpoint_layout = QtWidgets.QVBoxLayout(endpoint_frame)
        endpoint_layout.setContentsMargins(22, 18, 22, 18)
        endpoint_layout.setSpacing(8)

        endpoint_value = QtWidgets.QLabel(self.api_base.replace("https://", "").replace("http://", ""), endpoint_frame)
        endpoint_value.setObjectName("endpointValue")
        endpoint_value.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
        endpoint_value.setWordWrap(True)

        endpoint_layout.addWidget(endpoint_value)

        art_layout.addWidget(art_badge)
        art_layout.addWidget(art_title)
        art_layout.addWidget(preview, 1)
        art_layout.addWidget(endpoint_frame)

        auth_layout = QtWidgets.QVBoxLayout(auth_panel)
        auth_layout.setContentsMargins(34, 34, 34, 34)
        auth_layout.setSpacing(16)

        form_badge = QtWidgets.QLabel("УПРАВЛЕНИЕ ПОТОКОМ", auth_panel)
        form_badge.setObjectName("formBadge")

        self.label.setParent(auth_panel)
        self.label.setObjectName("formTitle")
        self.label.setText("Авторизация оператора")
        self.label.setAlignment(QtCore.Qt.AlignmentFlag.AlignLeft | QtCore.Qt.AlignmentFlag.AlignVCenter)

        subtitle = QtWidgets.QLabel(
            "Отправьте событие входа или запустите готовый сценарий для демонстрации работы Cyber Vis.",
            auth_panel,
        )
        subtitle.setObjectName("formSubtitle")
        subtitle.setWordWrap(True)
        subtitle.setText("Отправьте событие авторизации на сервер Cyber Vis и отследите его в оперативной панели.")

        self.label_2.setParent(auth_panel)
        self.label_2.setObjectName("fieldCaption")
        self.label_2.setText("Логин")
        self.label_2.setAlignment(QtCore.Qt.AlignmentFlag.AlignLeft | QtCore.Qt.AlignmentFlag.AlignBottom)

        self.lineEdit.setParent(auth_panel)
        self.lineEdit.setObjectName("fieldInput")
        self.lineEdit.setPlaceholderText("Введите имя пользователя")
        self.lineEdit.setClearButtonEnabled(True)

        self.label_3.setParent(auth_panel)
        self.label_3.setObjectName("fieldCaption")
        self.label_3.setText("Пароль")
        self.label_3.setAlignment(QtCore.Qt.AlignmentFlag.AlignLeft | QtCore.Qt.AlignmentFlag.AlignBottom)

        self.lineEdit_2.setParent(auth_panel)
        self.lineEdit_2.setObjectName("fieldInput")
        self.lineEdit_2.setPlaceholderText("Введите пароль")
        self.lineEdit_2.setEchoMode(QtWidgets.QLineEdit.EchoMode.Password)

        credentials_note = QtWidgets.QLabel(
            "Кнопка входа отправляет событие авторизации, а сценарии ниже имитируют веб-активность для панели и аналитики.",
            auth_panel,
        )
        credentials_note.setObjectName("credentialsNote")
        credentials_note.setWordWrap(True)
        credentials_note.setText(
            "Кнопка входа отправляет событие авторизации в backend, после чего оно сразу появляется в мониторинге и аналитике."
        )

        scenarios_frame = QtWidgets.QFrame(auth_panel)
        scenarios_frame.setObjectName("scenariosFrame")
        scenarios_frame.setAttribute(QtCore.Qt.WidgetAttribute.WA_StyledBackground, True)
        scenarios_layout = QtWidgets.QVBoxLayout(scenarios_frame)
        scenarios_layout.setContentsMargins(18, 18, 18, 18)
        scenarios_layout.setSpacing(14)

        scenarios_title = QtWidgets.QLabel("Демонстрационные сценарии", scenarios_frame)
        scenarios_title.setObjectName("scenarioTitle")

        scenarios_copy = QtWidgets.QLabel(
            "Отправляют готовые пакеты событий через /api/events/ingest и сразу создают заметную активность в панели и аналитике.",
            scenarios_frame,
        )
        scenarios_copy.setObjectName("scenarioCopy")
        scenarios_copy.setWordWrap(True)

        scenario_grid = QtWidgets.QGridLayout()
        scenario_grid.setContentsMargins(0, 0, 0, 0)
        scenario_grid.setHorizontalSpacing(12)
        scenario_grid.setVerticalSpacing(12)

        for index, scenario in enumerate(SCENARIO_DEFINITIONS):
            button = QtWidgets.QPushButton(scenario["label"], scenarios_frame)
            button.setObjectName("scenarioButton")
            button.setProperty("scenario", "true")
            button.setProperty("tone", scenario["tone"])
            button.setCursor(QtGui.QCursor(QtCore.Qt.CursorShape.PointingHandCursor))
            button.setToolTip(scenario["description"])
            button.clicked.connect(
                lambda _, scenario_key=scenario["key"], scenario_label=scenario["label"]: self.send_scenario_in_thread(
                    scenario_key,
                    scenario_label,
                )
            )

            note = QtWidgets.QLabel(scenario["description"], scenarios_frame)
            note.setObjectName("scenarioNote")
            note.setWordWrap(True)

            card = QtWidgets.QFrame(scenarios_frame)
            card.setObjectName("scenarioCard")
            card.setAttribute(QtCore.Qt.WidgetAttribute.WA_StyledBackground, True)
            card_layout = QtWidgets.QVBoxLayout(card)
            card_layout.setContentsMargins(14, 14, 14, 14)
            card_layout.setSpacing(10)
            card_layout.addWidget(button)
            card_layout.addWidget(note)

            row = index // 2
            column = index % 2
            scenario_grid.addWidget(card, row, column)
            self.scenarioButtons.append(button)
            self.defaultScenarioTexts[button] = scenario["label"]

        scenarios_layout.addWidget(scenarios_title)
        scenarios_layout.addWidget(scenarios_copy)
        scenarios_layout.addLayout(scenario_grid)
        if not SHOW_DEMO_SCENARIOS:
            scenarios_frame.hide()

        self.statusFrame = QtWidgets.QFrame(auth_panel)
        self.statusFrame.setObjectName("statusFrame")
        self.statusFrame.setProperty("state", "idle")
        self.statusFrame.setAttribute(QtCore.Qt.WidgetAttribute.WA_StyledBackground, True)
        status_layout = QtWidgets.QHBoxLayout(self.statusFrame)
        status_layout.setContentsMargins(18, 14, 18, 14)
        status_layout.setSpacing(10)

        self.statusLabel = QtWidgets.QLabel(self.statusFrame)
        self.statusLabel.setObjectName("statusLabel")
        self.statusLabel.setWordWrap(True)
        status_layout.addWidget(self.statusLabel)

        button_row = QtWidgets.QHBoxLayout()
        button_row.setSpacing(14)

        self.pushButton.setParent(auth_panel)
        self.pushButton.setObjectName("primaryButton")
        self.pushButton.setText("Отправить вход")
        self.pushButton.setCursor(QtGui.QCursor(QtCore.Qt.CursorShape.PointingHandCursor))

        self.pushButton_2.setParent(auth_panel)
        self.pushButton_2.setObjectName("secondaryButton")
        self.pushButton_2.setText("Закрыть")
        self.pushButton_2.setCursor(QtGui.QCursor(QtCore.Qt.CursorShape.PointingHandCursor))

        button_row.addWidget(self.pushButton, 2)
        button_row.addWidget(self.pushButton_2, 1)

        auth_layout.addWidget(form_badge)
        auth_layout.addWidget(self.label)
        auth_layout.addWidget(subtitle)
        auth_layout.addSpacing(8)
        auth_layout.addWidget(self.label_2)
        auth_layout.addWidget(self.lineEdit)
        auth_layout.addWidget(self.label_3)
        auth_layout.addWidget(self.lineEdit_2)
        auth_layout.addWidget(credentials_note)
        auth_layout.addSpacing(8)
        auth_layout.addWidget(scenarios_frame)
        auth_layout.addWidget(self.statusFrame)
        auth_layout.addStretch()
        auth_layout.addLayout(button_row)

        self.apply_shadow(self.pushButton, QtGui.QColor(85, 165, 255, 72), 28, 0, 10)

    def apply_styles(self) -> None:
        self.setStyleSheet(
            """
            QWidget#centralwidget {
                background:
                    qradialgradient(cx:0.12, cy:0.08, radius:1.25, fx:0.12, fy:0.08,
                        stop:0 rgba(46, 102, 198, 255),
                        stop:0.26 rgba(16, 33, 72, 255),
                        stop:0.7 rgba(7, 14, 29, 255),
                        stop:1 rgba(3, 8, 18, 255));
                color: #eef4ff;
                font-family: "Segoe UI";
            }
            QScrollArea#authScroll {
                background: transparent;
                border: none;
            }
            QScrollBar:vertical {
                background: rgba(255, 255, 255, 0.04);
                width: 10px;
                margin: 24px 0 24px 0;
                border-radius: 5px;
            }
            QScrollBar::handle:vertical {
                background: rgba(113, 173, 255, 0.42);
                min-height: 56px;
                border-radius: 5px;
            }
            QScrollBar::handle:vertical:hover {
                background: rgba(113, 173, 255, 0.58);
            }
            QScrollBar::sub-line:vertical,
            QScrollBar::add-line:vertical,
            QScrollBar::sub-page:vertical,
            QScrollBar::add-page:vertical {
                background: transparent;
                border: none;
                height: 0;
            }
            QFrame#artPanel, QFrame#authPanel {
                border-radius: 32px;
                border: 1px solid rgba(123, 163, 255, 42);
                background:
                    qlineargradient(x1:0, y1:0, x2:1, y2:1,
                        stop:0 rgba(10, 20, 38, 228),
                        stop:1 rgba(6, 12, 24, 218));
            }
            QLabel#artBadge, QLabel#formBadge {
                color: #86d5ff;
                font-size: 11px;
                font-weight: 700;
                letter-spacing: 1.8px;
            }
            QLabel#artTitle {
                color: #f6fbff;
                font-size: 30px;
                font-weight: 700;
                line-height: 1.12;
            }
            QLabel#formSubtitle, QLabel#credentialsNote {
                color: rgba(214, 228, 248, 0.82);
                font-size: 14px;
                line-height: 1.45;
            }
            QFrame#scenariosFrame {
                border-radius: 24px;
                background: rgba(255, 255, 255, 0.04);
                border: 1px solid rgba(133, 179, 255, 0.14);
            }
            QLabel#scenarioTitle {
                color: #f5fbff;
                font-size: 18px;
                font-weight: 700;
            }
            QLabel#scenarioCopy, QLabel#scenarioNote {
                color: rgba(214, 228, 248, 0.8);
                font-size: 13px;
                line-height: 1.45;
            }
            QFrame#scenarioCard {
                border-radius: 18px;
                background: rgba(7, 15, 29, 0.64);
                border: 1px solid rgba(126, 164, 255, 0.12);
            }
            QFrame#endpointFrame {
                border-radius: 24px;
                background: rgba(255, 255, 255, 0.04);
                border: 1px solid rgba(133, 179, 255, 0.14);
            }
            QLabel#endpointValue {
                color: #f3f8ff;
                font-size: 20px;
                font-weight: 700;
            }
            QLabel#formTitle {
                color: #f7fbff;
                font-size: 34px;
                font-weight: 700;
                padding: 0;
            }
            QLabel#fieldCaption {
                color: #d5e8ff;
                font-size: 14px;
                font-weight: 600;
                padding-left: 2px;
            }
            QLineEdit#fieldInput {
                min-height: 58px;
                padding: 0 18px;
                border-radius: 18px;
                border: 1px solid rgba(126, 164, 255, 0.18);
                background: rgba(5, 12, 25, 0.72);
                color: #f3f8ff;
                font-size: 16px;
                selection-background-color: rgba(76, 146, 255, 0.65);
            }
            QLineEdit#fieldInput:focus {
                border: 1px solid rgba(92, 184, 255, 0.92);
                background: rgba(7, 16, 30, 0.94);
            }
            QLineEdit#fieldInput::placeholder {
                color: rgba(193, 210, 233, 0.48);
            }
            QFrame#statusFrame {
                border-radius: 20px;
                border: 1px solid rgba(133, 179, 255, 0.16);
                background: rgba(255, 255, 255, 0.05);
            }
            QFrame#statusFrame[state="idle"] {
                background: rgba(90, 128, 198, 0.1);
                border: 1px solid rgba(128, 172, 255, 0.18);
            }
            QFrame#statusFrame[state="pending"] {
                background: rgba(255, 196, 87, 0.1);
                border: 1px solid rgba(255, 196, 87, 0.28);
            }
            QFrame#statusFrame[state="success"] {
                background: rgba(61, 212, 161, 0.1);
                border: 1px solid rgba(61, 212, 161, 0.28);
            }
            QFrame#statusFrame[state="error"] {
                background: rgba(255, 107, 138, 0.1);
                border: 1px solid rgba(255, 107, 138, 0.28);
            }
            QLabel#statusLabel {
                color: #ecf5ff;
                font-size: 14px;
                font-weight: 600;
            }
            QPushButton {
                min-height: 58px;
                border-radius: 18px;
                font-size: 16px;
                font-weight: 700;
                padding: 0 24px;
            }
            QPushButton#primaryButton {
                color: #ffffff;
                border: 0;
                background:
                    qlineargradient(x1:0, y1:0, x2:1, y2:0,
                        stop:0 #2b8cff,
                        stop:0.56 #4f7cff,
                        stop:1 #00c8ff);
            }
            QPushButton#primaryButton:hover {
                background:
                    qlineargradient(x1:0, y1:0, x2:1, y2:0,
                        stop:0 #3c98ff,
                        stop:0.56 #6688ff,
                        stop:1 #22d3ff);
            }
            QPushButton#primaryButton:pressed {
                background: #2d73d9;
            }
            QPushButton#primaryButton:disabled {
                color: rgba(255, 255, 255, 0.72);
                background: rgba(87, 136, 214, 0.48);
            }
            QPushButton#secondaryButton {
                color: #d8ebff;
                border: 1px solid rgba(126, 164, 255, 0.22);
                background: rgba(255, 255, 255, 0.04);
            }
            QPushButton#secondaryButton:hover {
                background: rgba(255, 255, 255, 0.08);
                border: 1px solid rgba(126, 164, 255, 0.36);
            }
            QPushButton#secondaryButton:pressed {
                background: rgba(255, 255, 255, 0.12);
            }
            QPushButton#scenarioButton {
                min-height: 48px;
                border-radius: 14px;
                color: #eff6ff;
                border: 1px solid rgba(126, 164, 255, 0.18);
                background: rgba(255, 255, 255, 0.04);
                text-align: left;
                padding: 0 16px;
            }
            QPushButton#scenarioButton:hover {
                background: rgba(255, 255, 255, 0.08);
            }
            QPushButton#scenarioButton[tone="warning"] {
                border: 1px solid rgba(251, 191, 36, 0.28);
                background: rgba(251, 191, 36, 0.1);
            }
            QPushButton#scenarioButton[tone="warning"]:hover {
                background: rgba(251, 191, 36, 0.16);
            }
            QPushButton#scenarioButton[tone="danger"] {
                border: 1px solid rgba(248, 113, 113, 0.28);
                background: rgba(248, 113, 113, 0.1);
            }
            QPushButton#scenarioButton[tone="danger"]:hover {
                background: rgba(248, 113, 113, 0.16);
            }
            QPushButton#scenarioButton[tone="accent"] {
                border: 1px solid rgba(56, 189, 248, 0.28);
                background: rgba(56, 189, 248, 0.1);
            }
            QPushButton#scenarioButton[tone="accent"]:hover {
                background: rgba(56, 189, 248, 0.16);
            }
            QPushButton#scenarioButton[tone="violet"] {
                border: 1px solid rgba(168, 85, 247, 0.28);
                background: rgba(168, 85, 247, 0.1);
            }
            QPushButton#scenarioButton[tone="violet"]:hover {
                background: rgba(168, 85, 247, 0.16);
            }
            """
        )

    def bind_actions(self) -> None:
        self.pushButton.clicked.connect(self.send_data_in_thread)
        self.pushButton_2.clicked.connect(self.close)
        self.lineEdit.returnPressed.connect(self.send_data_in_thread)
        self.lineEdit_2.returnPressed.connect(self.send_data_in_thread)
        self.pushButton.setDefault(True)

    def populate_defaults(self) -> None:
        self.lineEdit.setText("ilya")
        self.lineEdit_2.setText("1111")
        self.lineEdit.setFocus()

    def apply_shadow(
        self,
        widget: QtWidgets.QWidget,
        color: QtGui.QColor,
        blur_radius: int,
        offset_x: int,
        offset_y: int,
    ) -> None:
        shadow = QtWidgets.QGraphicsDropShadowEffect(widget)
        shadow.setBlurRadius(blur_radius)
        shadow.setOffset(offset_x, offset_y)
        shadow.setColor(color)
        widget.setGraphicsEffect(shadow)

    def set_status_message(self, text: str, state: str = "idle") -> None:
        self.statusLabel.setText(text)
        self.statusFrame.setProperty("state", state)
        self.statusFrame.style().unpolish(self.statusFrame)
        self.statusFrame.style().polish(self.statusFrame)
        self.statusLabel.style().unpolish(self.statusLabel)
        self.statusLabel.style().polish(self.statusLabel)

    def set_action_buttons_enabled(self, enabled: bool) -> None:
        self.pushButton.setEnabled(enabled)
        for button in self.scenarioButtons:
            button.setEnabled(enabled)

    def reset_scenario_button_texts(self) -> None:
        for button, text in self.defaultScenarioTexts.items():
            button.setText(text)

    def send_data_in_thread(self) -> None:
        username = self.lineEdit.text().strip()
        password = self.lineEdit_2.text()

        if not username or not password:
            self.set_status_message("Введите логин и пароль перед отправкой.", "error")
            return

        logger.info("Запуск отправки события авторизации")
        self.set_action_buttons_enabled(False)
        self.pushButton.setText("Отправка...")
        self.reset_scenario_button_texts()
        self.set_status_message("Отправляю событие авторизации на сервер.", "pending")

        thread = threading.Thread(target=self.send_data_thread, args=(username, password), daemon=True)
        thread.start()

    def send_scenario_in_thread(self, scenario_key: str, scenario_label: str) -> None:
        logger.info("Запуск demo-сценария: %s", scenario_key)
        self.set_action_buttons_enabled(False)
        self.pushButton.setText("Войти в систему")
        self.reset_scenario_button_texts()

        button = next((item for item in self.scenarioButtons if self.defaultScenarioTexts.get(item) == scenario_label), None)
        if button is not None:
            button.setText("Отправка...")

        self.set_status_message(f"Отправляю сценарий «{scenario_label}» в поток событий.", "pending")
        thread = threading.Thread(
            target=self.send_scenario_thread,
            args=(scenario_key, scenario_label),
            daemon=True,
        )
        thread.start()

    def send_data_thread(self, username: str, password: str) -> None:
        login_url = f"{self.api_base}/api/auth/login"

        try:
            logger.info("Подготовка запроса к серверу")
            ip_address = self.detect_ip_address()

            json_data = {
                "username": username,
                "password": password,
                "client_type": "desktop",
                "user_agent": "PyQt-Auth-Client/1.0",
                "ip_address": ip_address,
            }
            headers = {
                "User-Agent": "PyQt-Auth-Client/1.0",
                "Content-Type": "application/json",
            }

            response = requests.post(login_url, json=json_data, headers=headers, timeout=4)
            logger.info("Ответ сервера получен: %s", response.status_code)
            payload = response.json()
            success = payload.get("success", False)
            logger.debug("Ответ сервера: %s", payload)

            QtCore.QMetaObject.invokeMethod(
                self,
                "update_ui_after_send",
                QtCore.Qt.ConnectionType.QueuedConnection,
                QtCore.Q_ARG(bool, success),
            )
        except ValueError:
            logger.exception("Сервер вернул некорректный JSON")
            QtCore.QMetaObject.invokeMethod(
                self,
                "update_ui_error",
                QtCore.Qt.ConnectionType.QueuedConnection,
                QtCore.Q_ARG(str, "Сервер вернул некорректный ответ."),
            )
        except requests.exceptions.ConnectionError:
            logger.exception("Не удалось подключиться к серверу")
            QtCore.QMetaObject.invokeMethod(
                self,
                "update_ui_error",
                QtCore.Qt.ConnectionType.QueuedConnection,
                QtCore.Q_ARG(str, f"Нет соединения с {login_url}."),
            )
        except requests.exceptions.Timeout:
            logger.exception("Сервер не ответил вовремя")
            QtCore.QMetaObject.invokeMethod(
                self,
                "update_ui_error",
                QtCore.Qt.ConnectionType.QueuedConnection,
                QtCore.Q_ARG(str, "Сервер не ответил вовремя."),
            )
        except requests.exceptions.RequestException as exc:
            logger.exception("Ошибка сетевого запроса")
            QtCore.QMetaObject.invokeMethod(
                self,
                "update_ui_error",
                QtCore.Qt.ConnectionType.QueuedConnection,
                QtCore.Q_ARG(str, f"Ошибка сетевого запроса: {str(exc)[:80]}"),
            )
        except Exception as exc:
            logger.exception("Неожиданная ошибка")
            QtCore.QMetaObject.invokeMethod(
                self,
                "update_ui_error",
                QtCore.Qt.ConnectionType.QueuedConnection,
                QtCore.Q_ARG(str, f"Неожиданная ошибка: {str(exc)[:80]}"),
            )

    def build_scenario_events(self, scenario_key: str) -> list[dict]:
        base_time = datetime.now() - timedelta(seconds=24)
        host_name = socket.gethostname()

        scenarios = {
            "404_burst": {
                "ip": "91.200.12.42",
                "service_name": "nginx",
                "attack_type": "suspicious_404_burst",
                "threat_level": "high",
                "username": "web-probe",
                "paths": [
                    "/backup.zip",
                    "/admin",
                    "/admin/login",
                    "/phpmyadmin",
                    "/.env",
                ],
                "reason_prefix": "Серия запросов к несуществующей странице",
            },
            "path_scan": {
                "ip": "185.17.25.77",
                "service_name": "nginx",
                "attack_type": "path_scanning",
                "threat_level": "high",
                "username": "scanner",
                "paths": [
                    "/.git/config",
                    "/wp-login.php",
                    "/server-status",
                    "/config.php",
                    "/actuator/health",
                    "/admin/panel",
                ],
                "reason_prefix": "Подозрительный запрос к служебному пути",
            },
            "traffic_surge": {
                "ip": "45.146.164.11",
                "service_name": "reverse_proxy",
                "attack_type": "high_request_rate",
                "threat_level": "medium",
                "username": "burst-client",
                "paths": [
                    "/api/login",
                    "/api/login",
                    "/api/login",
                    "/api/login",
                    "/api/status",
                    "/api/status",
                    "/api/status",
                    "/api/status",
                ],
                "reason_prefix": "Зафиксирован всплеск запросов к endpoint",
            },
            "service_probe": {
                "ip": "103.245.222.133",
                "service_name": "apache",
                "attack_type": "service_probe",
                "threat_level": "medium",
                "username": "service-check",
                "paths": [
                    "/remote/login",
                    "/owa/auth/logon.aspx",
                    "/vpn/index.html",
                    "/admin/api",
                ],
                "reason_prefix": "Попытка проверить интерфейс",
            },
        }

        scenario = scenarios.get(scenario_key)
        if not scenario:
            raise ValueError(f"Неизвестный сценарий: {scenario_key}")

        events = []
        for index, path in enumerate(scenario["paths"]):
            timestamp = (base_time + timedelta(seconds=index * 3)).isoformat()
            http_status = 404 if scenario_key in {"404_burst", "path_scan"} else 200
            http_method = "GET" if index % 2 == 0 else "POST"
            events.append(
                {
                    "timestamp": timestamp,
                    "username": scenario["username"],
                    "ip_address": scenario["ip"],
                    "success": False,
                    "reason": f"{scenario['reason_prefix']} {path}",
                    "log_source": "demo_web",
                    "source_host": host_name,
                    "service_name": scenario["service_name"],
                    "event_category": "web_security",
                    "attack_type": scenario["attack_type"],
                    "threat_level": scenario["threat_level"],
                    "request_path": path,
                    "http_method": http_method,
                    "http_status": http_status,
                    "user_agent": f"DesktopScenario/{scenario_key}",
                    "request_rate": len(scenario["paths"]),
                }
            )

        return events

    def send_scenario_thread(self, scenario_key: str, scenario_label: str) -> None:
        ingest_url = f"{self.api_base}/api/events/ingest"

        try:
            scenario_events = self.build_scenario_events(scenario_key)
            session = requests.Session()
            headers = {
                "User-Agent": "PyQt-Scenario-Client/1.0",
                "Content-Type": "application/json",
            }

            sent_count = 0
            accepted_count = 0
            suppressed_count = 0
            protection_messages: list[str] = []
            for event in scenario_events:
                payload = {
                    "raw_message": json.dumps(event, ensure_ascii=False),
                    "log_source": event["log_source"],
                    "source_host": event["source_host"],
                    "service_name": event["service_name"],
                    "client_type": "desktop",
                    "user_agent": "PyQt-Scenario-Client/1.0",
                    "ingest_method": "desktop_scenario",
                }
                response = session.post(ingest_url, json=payload, headers=headers, timeout=4)
                response.raise_for_status()
                response_payload = response.json()
                sent_count += 1
                if response_payload.get("data"):
                    accepted_count += 1
                if response_payload.get("suppressed"):
                    suppressed_count += 1

                protection_message = response_payload.get("blocked_message")
                if protection_message:
                    normalized_message = str(protection_message).strip()
                    if normalized_message and normalized_message not in protection_messages:
                        protection_messages.append(normalized_message)

            logger.info("Сценарий %s отправлен, событий: %s", scenario_key, sent_count)
            QtCore.QMetaObject.invokeMethod(
                self,
                "update_scenario_success",
                QtCore.Qt.ConnectionType.QueuedConnection,
                QtCore.Q_ARG(str, scenario_label),
                QtCore.Q_ARG(int, accepted_count),
                QtCore.Q_ARG(int, suppressed_count),
                QtCore.Q_ARG(str, protection_messages[0] if protection_messages else ""),
            )
        except ValueError as exc:
            logger.exception("Ошибка подготовки сценария")
            QtCore.QMetaObject.invokeMethod(
                self,
                "update_ui_error",
                QtCore.Qt.ConnectionType.QueuedConnection,
                QtCore.Q_ARG(str, str(exc)),
            )
        except requests.exceptions.ConnectionError:
            logger.exception("Не удалось подключиться к серверу для сценария")
            QtCore.QMetaObject.invokeMethod(
                self,
                "update_ui_error",
                QtCore.Qt.ConnectionType.QueuedConnection,
                QtCore.Q_ARG(str, f"Нет соединения с {ingest_url}."),
            )
        except requests.exceptions.Timeout:
            logger.exception("Сервер не ответил вовремя при сценарии")
            QtCore.QMetaObject.invokeMethod(
                self,
                "update_ui_error",
                QtCore.Qt.ConnectionType.QueuedConnection,
                QtCore.Q_ARG(str, "Сценарий не успел отправиться: таймаут сервера."),
            )
        except requests.exceptions.RequestException as exc:
            logger.exception("Ошибка сетевого запроса при сценарии")
            QtCore.QMetaObject.invokeMethod(
                self,
                "update_ui_error",
                QtCore.Qt.ConnectionType.QueuedConnection,
                QtCore.Q_ARG(str, f"Ошибка сценария: {str(exc)[:80]}"),
            )
        except Exception as exc:
            logger.exception("Неожиданная ошибка сценария")
            QtCore.QMetaObject.invokeMethod(
                self,
                "update_ui_error",
                QtCore.Qt.ConnectionType.QueuedConnection,
                QtCore.Q_ARG(str, f"Неожиданная ошибка сценария: {str(exc)[:80]}"),
            )

    def detect_ip_address(self) -> str:
        try:
            response = requests.get("https://api.ipify.org?format=json", timeout=2)
            if response.ok:
                public_ip = response.json().get("ip")
                if public_ip:
                    return public_ip
        except Exception:
            logger.debug("Не удалось получить публичный IP через ipify", exc_info=True)

        local_socket = None
        try:
            local_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            local_socket.connect(("8.8.8.8", 80))
            return local_socket.getsockname()[0]
        except Exception:
            logger.debug("Не удалось определить outbound IP", exc_info=True)
            return "127.0.0.1"
        finally:
            if local_socket is not None:
                try:
                    local_socket.close()
                except Exception:
                    pass

    @QtCore.pyqtSlot(bool)
    def update_ui_after_send(self, success: bool) -> None:
        logger.info("Обновление UI после отправки. Успех: %s", success)

        if success:
            self.pushButton.setText("Отправлено")
            self.set_status_message("Событие авторизации отправлено в поток Cyber Vis.", "success")
        else:
            self.pushButton.setText("Повторить")
            self.set_status_message("Сервер отклонил авторизацию. Проверьте логин и пароль.", "error")

        QtCore.QTimer.singleShot(STATUS_MESSAGE_DURATION_MS, self.reset_ui)

    @QtCore.pyqtSlot(str)
    def update_ui_error(self, error_msg: str) -> None:
        logger.error("Обновление UI с ошибкой: %s", error_msg)
        self.pushButton.setText("Повторить")
        self.reset_scenario_button_texts()
        self.set_status_message(error_msg, "error")
        QtCore.QTimer.singleShot(STATUS_MESSAGE_DURATION_MS, self.reset_ui)

    @QtCore.pyqtSlot(str, int)
    def update_scenario_success(self, scenario_label: str, sent_count: int) -> None:
        logger.info("Сценарий %s завершен успешно, событий: %s", scenario_label, sent_count)
        self.reset_scenario_button_texts()
        self.set_status_message(
            f"Сценарий «{scenario_label}» отправлен. Добавлено событий: {sent_count}.",
            "success",
        )
        QtCore.QTimer.singleShot(STATUS_MESSAGE_DURATION_MS, self.reset_ui)

    @QtCore.pyqtSlot(str, int, int, str)
    def update_scenario_success(self, scenario_label: str, accepted_count: int, suppressed_count: int, protection_message: str) -> None:
        logger.info(
            "Сценарий %s завершен. accepted=%s suppressed=%s protection=%s",
            scenario_label,
            accepted_count,
            suppressed_count,
            bool(protection_message),
        )
        self.reset_scenario_button_texts()
        if protection_message:
            summary = (
                f"Сценарий «{scenario_label}» запущен. Защита сработала: принято {accepted_count}, "
                f"подавлено после блокировки {suppressed_count}. {protection_message}"
            )
        else:
            summary = f"Сценарий «{scenario_label}» отправлен. Добавлено событий: {accepted_count}."

        self.set_status_message(summary, "success")
        QtCore.QTimer.singleShot(STATUS_MESSAGE_DURATION_MS, self.reset_ui)

    def reset_ui(self) -> None:
        logger.info("Сброс UI в исходное состояние")
        self.set_action_buttons_enabled(True)
        self.pushButton.setText("Отправить вход")
        self.reset_scenario_button_texts()
        self.set_status_message("Приложение готово к работе.", "idle")


if __name__ == "__main__":
    import signal

    signal.signal(signal.SIGINT, signal.SIG_DFL)
    logger.info("Запуск desktop-клиента PyQt")

    app = QtWidgets.QApplication(sys.argv)
    icon_path = get_runtime_path("assets", "desktop_icon.ico")
    if icon_path.exists():
        app.setWindowIcon(QtGui.QIcon(str(icon_path)))

    window = SimpleAuthSender()
    if icon_path.exists():
        window.setWindowIcon(QtGui.QIcon(str(icon_path)))
    window.show()

    try:
        exit_code = app.exec()
        logger.info("Приложение завершено с кодом: %s", exit_code)
        sys.exit(exit_code)
    except KeyboardInterrupt:
        logger.info("Приложение закрыто по Ctrl+C")
    except Exception as exc:
        logger.error("Критическая ошибка приложения: %s", exc, exc_info=True)
        print(f"Ошибка: {exc}")
