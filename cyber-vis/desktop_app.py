import logging
import math
import os
import socket
import sys
import threading
from pathlib import Path

import requests
from PyQt6 import QtCore, QtGui, QtWidgets

from loginui import Ui_MainWindow

DEFAULT_API_BASE = "https://api.cybattack.ru"
WINDOW_WIDTH = 1080
WINDOW_HEIGHT = 680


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
        self.setMinimumHeight(300)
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

        caption_font = QtGui.QFont("Segoe UI Semibold", 10)
        painter.setFont(caption_font)
        painter.setPen(QtGui.QColor(155, 198, 255, 215))
        painter.drawText(rect.adjusted(24, 22, -24, -24), "Живой контур потока")

        meta_font = QtGui.QFont("Segoe UI", 10)
        painter.setFont(meta_font)
        painter.setPen(QtGui.QColor(185, 205, 234, 168))
        painter.drawText(
            QtCore.QRectF(rect.left() + 24, rect.bottom() - 42, rect.width() - 48, 22),
            QtCore.Qt.AlignmentFlag.AlignLeft | QtCore.Qt.AlignmentFlag.AlignVCenter,
            "Клиент -> API -> База данных -> Мониторинг",
        )


class SimpleAuthSender(QtWidgets.QMainWindow, Ui_MainWindow):
    def __init__(self):
        super().__init__()
        self.setupUi(self)
        self.api_base = get_api_base()
        self.statusLabel = None
        self.statusFrame = None

        self.configure_window()
        self.build_visual_layout()
        self.apply_styles()
        self.populate_defaults()
        self.bind_actions()
        self.set_status_message("Клиент готов к отправке события.", "idle")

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
        art_layout.setSpacing(18)

        art_badge = QtWidgets.QLabel("CYBER VIS / DESKTOP", art_panel)
        art_badge.setObjectName("artBadge")

        art_title = QtWidgets.QLabel("Локальный клиент\nвизуализации входа", art_panel)
        art_title.setObjectName("artTitle")

        art_text = QtWidgets.QLabel(
            "Отправляет событие авторизации в Cyber Vis и поддерживает демонстрацию реального потока без лишних действий.",
            art_panel,
        )
        art_text.setObjectName("artText")
        art_text.setWordWrap(True)

        preview = SignalPreviewWidget(art_panel)
        preview.setObjectName("signalPreview")

        chip_row = QtWidgets.QHBoxLayout()
        chip_row.setSpacing(10)
        for title in ("HTTPS", "SQLite", "Realtime"):
            chip = QtWidgets.QLabel(title, art_panel)
            chip.setProperty("chip", True)
            chip.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
            chip_row.addWidget(chip)

        endpoint_frame = QtWidgets.QFrame(art_panel)
        endpoint_frame.setObjectName("endpointFrame")
        endpoint_layout = QtWidgets.QVBoxLayout(endpoint_frame)
        endpoint_layout.setContentsMargins(18, 16, 18, 16)
        endpoint_layout.setSpacing(6)

        endpoint_caption = QtWidgets.QLabel("Текущий адрес API", endpoint_frame)
        endpoint_caption.setObjectName("endpointCaption")

        endpoint_value = QtWidgets.QLabel(self.api_base.replace("https://", "").replace("http://", ""), endpoint_frame)
        endpoint_value.setObjectName("endpointValue")

        endpoint_hint = QtWidgets.QLabel("События сразу попадают в backend и становятся доступны в панели мониторинга.", endpoint_frame)
        endpoint_hint.setObjectName("endpointHint")
        endpoint_hint.setWordWrap(True)

        endpoint_layout.addWidget(endpoint_caption)
        endpoint_layout.addWidget(endpoint_value)
        endpoint_layout.addWidget(endpoint_hint)

        art_layout.addWidget(art_badge)
        art_layout.addWidget(art_title)
        art_layout.addWidget(art_text)
        art_layout.addWidget(preview, 1)
        art_layout.addLayout(chip_row)
        art_layout.addWidget(endpoint_frame)

        auth_layout = QtWidgets.QVBoxLayout(auth_panel)
        auth_layout.setContentsMargins(34, 34, 34, 34)
        auth_layout.setSpacing(16)

        form_badge = QtWidgets.QLabel("ПАНЕЛЬ ВХОДА", auth_panel)
        form_badge.setObjectName("formBadge")

        self.label.setParent(auth_panel)
        self.label.setObjectName("formTitle")
        self.label.setText("Авторизация оператора")
        self.label.setAlignment(QtCore.Qt.AlignmentFlag.AlignLeft | QtCore.Qt.AlignmentFlag.AlignVCenter)

        subtitle = QtWidgets.QLabel(
            "Введите учетные данные и отправьте событие авторизации в поток Cyber Vis.",
            auth_panel,
        )
        subtitle.setObjectName("formSubtitle")
        subtitle.setWordWrap(True)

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
            "Клиент использует защищенный POST-запрос и передает IP рабочего места вместе с событием.",
            auth_panel,
        )
        credentials_note.setObjectName("credentialsNote")
        credentials_note.setWordWrap(True)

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
        self.pushButton.setText("Войти в систему")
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
            QLabel#artText, QLabel#formSubtitle, QLabel#credentialsNote, QLabel#endpointHint {
                color: rgba(214, 228, 248, 0.82);
                font-size: 14px;
                line-height: 1.45;
            }
            QLabel[chip="true"] {
                padding: 10px 14px;
                border-radius: 16px;
                background: rgba(255, 255, 255, 0.06);
                border: 1px solid rgba(133, 179, 255, 0.18);
                color: #d7ebff;
                font-size: 12px;
                font-weight: 600;
            }
            QFrame#endpointFrame {
                border-radius: 24px;
                background: rgba(255, 255, 255, 0.04);
                border: 1px solid rgba(133, 179, 255, 0.14);
            }
            QLabel#endpointCaption {
                color: #8bc8ff;
                font-size: 11px;
                font-weight: 700;
                letter-spacing: 1.4px;
            }
            QLabel#endpointValue {
                color: #f3f8ff;
                font-size: 22px;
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

    def send_data_in_thread(self) -> None:
        username = self.lineEdit.text().strip()
        password = self.lineEdit_2.text()

        if not username or not password:
            self.set_status_message("Введите логин и пароль перед отправкой.", "error")
            return

        logger.info("Запуск отправки события авторизации")
        self.pushButton.setEnabled(False)
        self.pushButton.setText("Отправка...")
        self.set_status_message("Отправляю событие на сервер и жду ответ.", "pending")

        thread = threading.Thread(target=self.send_data_thread, args=(username, password), daemon=True)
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
            self.set_status_message("Событие авторизации успешно зафиксировано.", "success")
        else:
            self.pushButton.setText("Повторить")
            self.set_status_message("Сервер отклонил авторизацию. Проверьте учетные данные.", "error")

        QtCore.QTimer.singleShot(2200, self.reset_ui)

    @QtCore.pyqtSlot(str)
    def update_ui_error(self, error_msg: str) -> None:
        logger.error("Обновление UI с ошибкой: %s", error_msg)
        self.pushButton.setText("Повторить")
        self.set_status_message(error_msg, "error")
        QtCore.QTimer.singleShot(2400, self.reset_ui)

    def reset_ui(self) -> None:
        logger.info("Сброс UI в исходное состояние")
        self.pushButton.setEnabled(True)
        self.pushButton.setText("Войти в систему")
        self.set_status_message("Клиент готов к отправке события.", "idle")


if __name__ == "__main__":
    import signal

    signal.signal(signal.SIGINT, signal.SIG_DFL)
    logger.info("Запуск desktop-клиента PyQt")

    app = QtWidgets.QApplication(sys.argv)
    window = SimpleAuthSender()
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
