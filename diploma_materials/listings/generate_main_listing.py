from __future__ import annotations

import html
import zipfile
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = ROOT / "diploma_materials" / "listings"
DOCX_PATH = OUT_DIR / "Cyber_Vis_main_listing.docx"
TXT_PATH = OUT_DIR / "Cyber_Vis_main_listing.txt"


SECTIONS = [
    {
        "title": "Листинг 1. Сервер FastAPI: прием, классификация и передача событий",
        "path": "cyber-vis/server.py",
        "ranges": [
            (1, 85, "модели запросов и создание FastAPI-приложения"),
            (392, 433, "классификация событий авторизации"),
            (544, 626, "сохранение события и автоматическая блокировка IP"),
            (712, 835, "обработка входа и прием строки журнала"),
            (873, 1005, "REST API и WebSocket для web-интерфейса"),
        ],
    },
    {
        "title": "Листинг 2. База данных SQLite",
        "path": "cyber-vis/database.py",
        "ranges": [
            (26, 111, "структура таблиц login_attempts и ip_blocks"),
            (115, 175, "добавление события в базу"),
            (247, 315, "вывод истории с фильтрами"),
            (757, 835, "запись и получение блокировок IP"),
        ],
    },
    {
        "title": "Листинг 3. Разбор журнала авторизации",
        "path": "cyber-vis/log_parser.py",
        "ranges": [
            (1, 140, "регулярные выражения, JSON-разбор и Linux auth события"),
        ],
    },
    {
        "title": "Листинг 4. Модуль чтения журнала",
        "path": "cyber-vis/log_watcher.py",
        "ranges": [
            (1, 75, "чтение файла и отправка новых строк в API"),
        ],
    },
    {
        "title": "Листинг 5. Desktop-клиент",
        "path": "cyber-vis/desktop_app.py",
        "ranges": [
            (280, 330, "поля ввода, статус и кнопки"),
            (539, 625, "отправка события авторизации на сервер"),
        ],
    },
    {
        "title": "Листинг 6. Оперативная панель",
        "path": "cybattack-main/app.js",
        "ranges": [
            (1220, 1285, "загрузка статистики, блокировок и аналитики"),
            (1410, 1450, "обработка WebSocket-сообщений"),
        ],
    },
    {
        "title": "Листинг 7. Аналитика",
        "path": "cybattack-main/analytics.js",
        "ranges": [
            (941, 995, "загрузка данных и построение аналитических графиков"),
            (1009, 1035, "WebSocket-обновления аналитики"),
        ],
    },
]


TEXT_REPLACEMENTS = {
    '"?????????????? ?????? ??????? ???????????"': '"Поддерживаются только события авторизации"',
    '"???????? ????"': '"Успешный вход"',
    '"?????? ???????????"': '"Ошибка авторизации"',
    '"??????? ???????"': '"Перебор паролей"',
    '"?????????? ???????"': '"Распыление паролей"',
    '"??????? ?????????????"': '"Перебор пользователей"',
    '"?????????????? ???????? ????"': '"Подозрительный успешный вход"',
}


def read_source_lines(relative_path: str) -> list[str]:
    return (ROOT / relative_path).read_text(encoding="utf-8", errors="replace").splitlines()


def clean_line(text: str) -> str:
    for old, new in TEXT_REPLACEMENTS.items():
        text = text.replace(old, new)
    return text


def excerpt(relative_path: str, start: int, end: int) -> list[str]:
    lines = read_source_lines(relative_path)
    result = []
    for index in range(max(start - 1, 0), min(end, len(lines))):
        result.append(f"{index + 1:04d} | {clean_line(lines[index])}")
    return result


def xml_text(text: str) -> str:
    return html.escape(text, quote=False)


def run_xml(text: str, font: str | None = None, size: int | None = None, bold: bool = False) -> str:
    props = []
    if font:
        props.append(f'<w:rFonts w:ascii="{font}" w:hAnsi="{font}" w:cs="{font}"/>')
    if bold:
        props.append("<w:b/>")
    if size:
        props.append(f'<w:sz w:val="{size}"/><w:szCs w:val="{size}"/>')
    rpr = f"<w:rPr>{''.join(props)}</w:rPr>" if props else ""
    return f'<w:r>{rpr}<w:t xml:space="preserve">{xml_text(text)}</w:t></w:r>'


def paragraph(text: str = "", style: str | None = None, code: bool = False) -> str:
    props = []
    if style:
        props.append(f'<w:pStyle w:val="{style}"/>')
    if code:
        props.append('<w:spacing w:line="158" w:lineRule="exact" w:before="0" w:after="0"/>')
    ppr = f"<w:pPr>{''.join(props)}</w:pPr>" if props else ""
    content = run_xml(text, font="Courier New", size=14) if code else run_xml(text)
    return f"<w:p>{ppr}{content}</w:p>"


def heading(text: str, level: int) -> str:
    return paragraph(text, style=f"Heading{level}")


def build_document_xml() -> str:
    body = [
        heading("Приложение А. Основной листинг программы Cyber Vis", 1),
        paragraph(
            "Документ содержит ключевые фрагменты исходного кода программного комплекса Cyber Vis: "
            "серверную часть, базу данных, обработку журнала, desktop-клиент, оперативную панель и аналитику."
        ),
        paragraph(
            "Подборка сделана как основной листинг для практической части дипломной работы "
            "и рассчитана примерно на 15 страниц Word."
        ),
        paragraph(""),
    ]

    for section in SECTIONS:
        body.append(heading(section["title"], 2))
        body.append(paragraph(f"Файл: {section['path']}"))
        for start, end, description in section["ranges"]:
            body.append(heading(f"Фрагмент: {description} (строки {start}-{end})", 3))
            body.extend(paragraph(line, code=True) for line in excerpt(section["path"], start, end))
            body.append(paragraph(""))

    section_props = """
    <w:sectPr>
      <w:pgSz w:w="11906" w:h="16838"/>
      <w:pgMar w:top="720" w:right="720" w:bottom="720" w:left="720" w:header="360" w:footer="360" w:gutter="0"/>
      <w:cols w:space="720"/>
      <w:docGrid w:linePitch="360"/>
    </w:sectPr>
    """
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f"<w:body>{''.join(body)}{section_props}</w:body></w:document>"
    )


def styles_xml() -> str:
    return """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:style w:type="paragraph" w:default="1" w:styleId="Normal">
    <w:name w:val="Normal"/><w:qFormat/>
    <w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:cs="Times New Roman"/><w:sz w:val="24"/><w:szCs w:val="24"/></w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Heading1">
    <w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/>
    <w:pPr><w:spacing w:before="200" w:after="120"/></w:pPr>
    <w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:sz w:val="32"/><w:szCs w:val="32"/></w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Heading2">
    <w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/>
    <w:pPr><w:spacing w:before="160" w:after="80"/></w:pPr>
    <w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:sz w:val="24"/><w:szCs w:val="24"/></w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Heading3">
    <w:name w:val="heading 3"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/>
    <w:pPr><w:spacing w:before="120" w:after="40"/></w:pPr>
    <w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr>
  </w:style>
</w:styles>"""


def content_types_xml() -> str:
    return """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
  <Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
  <Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>
</Types>"""


def root_rels_xml() -> str:
    return """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>
</Relationships>"""


def document_rels_xml() -> str:
    return """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>"""


def core_xml() -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <dc:title>Основной листинг программы Cyber Vis</dc:title>
  <dc:creator>Cyber Vis</dc:creator>
  <cp:lastModifiedBy>Cyber Vis</cp:lastModifiedBy>
  <dcterms:created xsi:type="dcterms:W3CDTF">{now}</dcterms:created>
  <dcterms:modified xsi:type="dcterms:W3CDTF">{now}</dcterms:modified>
</cp:coreProperties>"""


def app_xml() -> str:
    return """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">
  <Application>Cyber Vis</Application>
</Properties>"""


def build_txt() -> str:
    result = [
        "Приложение А. Основной листинг программы Cyber Vis",
        "Документ содержит ключевые фрагменты исходного кода.",
        "",
    ]
    for section in SECTIONS:
        result.append(section["title"])
        result.append(f"Файл: {section['path']}")
        for start, end, description in section["ranges"]:
            result.append(f"Фрагмент: {description} (строки {start}-{end})")
            result.extend(excerpt(section["path"], start, end))
            result.append("")
    return "\n".join(result)


def build_docx() -> None:
    with zipfile.ZipFile(DOCX_PATH, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", content_types_xml())
        archive.writestr("_rels/.rels", root_rels_xml())
        archive.writestr("word/_rels/document.xml.rels", document_rels_xml())
        archive.writestr("word/document.xml", build_document_xml())
        archive.writestr("word/styles.xml", styles_xml())
        archive.writestr("docProps/core.xml", core_xml())
        archive.writestr("docProps/app.xml", app_xml())
    TXT_PATH.write_text(build_txt(), encoding="utf-8")


if __name__ == "__main__":
    build_docx()
    print(DOCX_PATH)
    print(TXT_PATH)
