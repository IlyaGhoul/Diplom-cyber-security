"""Compatibility helpers for running the desktop client on PyQt5 or PyQt6."""

from __future__ import annotations

try:
    from PyQt6 import QtCore, QtGui, QtWidgets  # type: ignore

    QT_API = "PyQt6"
except ImportError:
    from PyQt5 import QtCore, QtGui, QtWidgets  # type: ignore

    QT_API = "PyQt5"


def _enum(container, scoped_name: str, fallback_name: str):
    scoped = getattr(container, scoped_name, None)
    if scoped is not None:
        return getattr(scoped, fallback_name)
    return getattr(container, fallback_name)


ALIGN_CENTER = _enum(QtCore.Qt, "AlignmentFlag", "AlignCenter")
ALIGN_LEFT = _enum(QtCore.Qt, "AlignmentFlag", "AlignLeft")
ALIGN_RIGHT = _enum(QtCore.Qt, "AlignmentFlag", "AlignRight")
ALIGN_BOTTOM = _enum(QtCore.Qt, "AlignmentFlag", "AlignBottom")
ALIGN_VCENTER = _enum(QtCore.Qt, "AlignmentFlag", "AlignVCenter")
ALIGN_LEADING = _enum(QtCore.Qt, "AlignmentFlag", "AlignLeading")

WA_TRANSLUCENT_BACKGROUND = _enum(QtCore.Qt, "WidgetAttribute", "WA_TranslucentBackground")
WA_STYLED_BACKGROUND = _enum(QtCore.Qt, "WidgetAttribute", "WA_StyledBackground")

RENDER_ANTIALIASING = _enum(QtGui.QPainter, "RenderHint", "Antialiasing")
BRUSH_NO = _enum(QtCore.Qt, "BrushStyle", "NoBrush")
PEN_NO = _enum(QtCore.Qt, "PenStyle", "NoPen")
CURSOR_POINTING_HAND = _enum(QtCore.Qt, "CursorShape", "PointingHandCursor")

SIZEPOLICY_EXPANDING = getattr(
    getattr(QtWidgets.QSizePolicy, "Policy", QtWidgets.QSizePolicy),
    "Expanding",
)
SIZEPOLICY_PREFERRED = getattr(
    getattr(QtWidgets.QSizePolicy, "Policy", QtWidgets.QSizePolicy),
    "Preferred",
)
LINEEDIT_ECHO_PASSWORD = getattr(
    getattr(QtWidgets.QLineEdit, "EchoMode", QtWidgets.QLineEdit),
    "Password",
)


def app_exec(app: QtWidgets.QApplication) -> int:
    exec_method = getattr(app, "exec", None)
    if callable(exec_method):
        return exec_method()
    return app.exec_()
