# CyberVis

Дипломный проект для визуализации кибератак и событий аутентификации в реальном времени.

## Рекомендуемая схема развертывания

- фронтенд на GitHub Pages
- FastAPI + SQLite на удаленном Windows-сервере
- Caddy на том же сервере для HTTPS и WSS

Для локального запуска в домашней или офисной сети в репозитории также есть HTTP-профиль с автоматическим определением LAN IP.

## Архитектура

- GitHub Pages отдает дашборд по `https://`
- backend тоже должен быть доступен по `https://`
- `Caddy` завершает TLS для `api.<ваш-домен>` и проксирует запросы в FastAPI внутри Docker
- SQLite хранится в Docker volume `sqlite_data`
- строки журналов безопасности можно отправлять через `POST /api/events/ingest`
- события журналов классифицируются по типам атак: `failed_login`, `brute_force`, `password_spraying`, `account_enumeration`
- дашборд показывает аналитику по источникам журналов, критичности, самым активным IP и целевым учетным записям

Внешние адреса:

- фронтенд: `https://<github-pages-site>`
- API: `https://api.<ваш-домен>/`
- WebSocket: `wss://api.<ваш-домен>/ws/monitor`

Аналитические endpoint'ы backend:

- `GET /api/stats`
- `GET /api/chart_data`
- `GET /api/analytics/summary`
- `POST /api/events/ingest`

Одного статического IP для GitHub Pages недостаточно. Браузеру нужен HTTPS-домен вида `https://api.cybattack.ru/`, а не сырой `http://<ip>`.

## Прямой запуск в локальной сети

Если у компьютера локальный адрес вида `192.168.x.x`, а внешний IP может меняться, используйте готовый launcher:

```powershell
C:\Users\user\Desktop\CyberVis Start Server.cmd
```

Что он делает:

- запускает Docker Desktop при необходимости
- определяет текущий LAN IP
- обновляет `.env` значением `CYBER_VIS_API_BASE=http://<текущий-lan-ip>/`
- запускает `docker compose -f compose.yaml -f compose.ip.yaml up -d --build`
- открывает `http://localhost/docs`

После запуска сервис доступен:

- локально на `http://localhost/docs`
- с других устройств в той же сети на `http://<текущий-lan-ip>/docs`
- из интернета только если роутер пробрасывает порт `80` на этот компьютер

Файл запуска на рабочем столе:

- `C:\Users\user\Desktop\CyberVis Start Server.cmd`

## Что нужно перед запуском

1. Домен или поддомен для API, например `api.cybattack.ru`
2. DNS `A` запись:
   `api.cybattack.ru -> 78.29.55.68`
3. Открытые входящие порты на Windows-сервере:
   - `80/tcp`
   - `443/tcp`
4. Запущенный Docker Desktop или Docker Engine

## Переменные окружения

Создайте `.env` в корне проекта, скопировав `.env.example`:

```powershell
Copy-Item .env.example .env
```

Для развертывания с `api.cybattack.ru` укажите:

```dotenv
CYBER_VIS_DB_PATH=/data/login_attempts.db
API_PORT=8000
CYBER_VIS_DOMAIN=api.cybattack.ru
CYBER_VIS_API_BASE=https://api.cybattack.ru/
```

Если используется другой домен, замените `CYBER_VIS_DOMAIN` и `CYBER_VIS_API_BASE`.

## Чек-лист запуска на Windows-сервере

1. Создать DNS-запись:
   `api.cybattack.ru -> 78.29.55.68`
2. Открыть правила Windows Firewall для `80/tcp` и `443/tcp`:

```powershell
New-NetFirewallRule -DisplayName "CyberVis HTTP" -Direction Inbound -Protocol TCP -LocalPort 80 -Action Allow
New-NetFirewallRule -DisplayName "CyberVis HTTPS" -Direction Inbound -Protocol TCP -LocalPort 443 -Action Allow
```

3. Запустить стек из корня проекта:

```powershell
docker compose -f compose.yaml -f compose.caddy.yaml up -d --build
```

4. Проверить статус контейнеров:

```powershell
docker compose -f compose.yaml -f compose.caddy.yaml ps
```

5. Проверить логи:

```powershell
docker compose -f compose.yaml -f compose.caddy.yaml logs --tail=100 caddy
docker compose -f compose.yaml -f compose.caddy.yaml logs --tail=100 api
```

6. Проверить в браузере:
   `https://api.cybattack.ru/docs`

Если страница открывается, HTTPS и reverse proxy работают.

## Фронтенд на GitHub Pages

GitHub Pages должен ссылаться на HTTPS-домен API, а не на сырой IP.

Обновить адреса API во фронтенде:

```powershell
python update_api_urls.py https://api.cybattack.ru/ "D:\path\to\cybattack.ru.github.io"
```

После этого закоммитить и запушить изменения во фронтенд-репозиторий.

## Desktop-клиент

На Windows:

```powershell
$env:CYBER_VIS_API_BASE="https://api.cybattack.ru/"
python .\cyber-vis\desktop_app.py
```

На Linux или macOS:

```bash
export CYBER_VIS_API_BASE="https://api.cybattack.ru/"
python3 ./cyber-vis/desktop_app.py
```

## Загрузка событий из журналов

Чтобы продемонстрировать цепочку дипломной темы "журналы событий -> анализ -> визуализация -> SQLite", в проект добавлен watcher журналов:

```powershell
docker compose -f compose.yaml exec -T api python /app/cyber-vis/log_watcher.py --file /app/cyber-vis/auth.log --api-base http://127.0.0.1:8000 --log-source linux_auth --once
```

Что делает этот сценарий:

- читает новые строки из файла журнала
- отправляет каждую строку в `POST /api/events/ingest`
- разбирает Linux auth/SSH и Windows Security-подобные записи
- дополняет события геолокацией и типом атаки
- сохраняет их в SQLite и отправляет обновления по WebSocket

## Примечания

- `compose.caddy.yaml` и `Caddyfile` уже содержат конфигурацию TLS-прокси для этой схемы
- в домашних и офисных сетях сервер обычно работает на локальном адресе вида `192.168.x.x`, а выход в интернет делает роутер
- временная директория `site/` не участвует в схеме GitHub Pages
- внешние браузерные клиенты должны использовать HTTPS-домен, а не `http://<server-ip>:8000`
