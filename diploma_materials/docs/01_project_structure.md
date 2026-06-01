# Структура проекта Cyber Vis

`Cyber Vis` построен как клиент-серверный программный комплекс для визуализации событий безопасности в реальном времени.

## Основные части

- `app.py` - точка входа backend-приложения для Docker/uvicorn.
- `cyber-vis/server.py` - FastAPI-сервер, API, WebSocket, классификация событий, блокировки IP.
- `cyber-vis/database.py` - работа с SQLite, таблицы событий и блокировок, статистика и фильтрация.
- `cyber-vis/log_parser.py` - разбор строк журнала авторизации.
- `cyber-vis/log_watcher.py` - чтение новых строк из файла журнала и отправка их в API.
- `cyber-vis/desktop_app.py` - desktop-клиент на PyQt6 для отправки события авторизации.
- `cybattack-main/index.html` - обзор системы.
- `cybattack-main/monitor.html` - оперативная панель мониторинга.
- `cybattack-main/analytics.html` - аналитика.
- `cybattack-main/app.js` - логика оперативной панели.
- `cybattack-main/analytics.js` - логика аналитики и realtime-обновлений.
- `compose.yaml` - запуск FastAPI и SQLite volume через Docker Compose.
- `compose.caddy.yaml` - запуск Caddy для HTTPS и раздачи frontend.
- `Caddyfile` - конфигурация reverse proxy и статического сайта.

## Общая схема работы

`Desktop-клиент / log_watcher -> FastAPI -> SQLite -> REST API + WebSocket -> web-интерфейс`

## Основные страницы web-интерфейса

- `index.html` - обзор системы.
- `monitor.html` - мониторинг авторизации, архив, фильтры и блокировки.
- `analytics.html` - графики, KPI и аналитические срезы.
- `detail.html` - детализация показателей.

