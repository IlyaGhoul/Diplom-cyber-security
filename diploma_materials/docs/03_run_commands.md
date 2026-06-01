# Команды запуска и проверки

## Запуск сервера и сайта

```powershell
docker compose -f compose.yaml -f compose.caddy.yaml up -d --build
```

## Проверка контейнеров

```powershell
docker compose -f compose.yaml -f compose.caddy.yaml ps
```

## Проверка логов

```powershell
docker compose -f compose.yaml -f compose.caddy.yaml logs --tail=100 api
docker compose -f compose.yaml -f compose.caddy.yaml logs --tail=100 caddy
```

## Проверка API

```powershell
Invoke-RestMethod https://api.cybattack.ru/api/stats
Invoke-RestMethod "https://api.cybattack.ru/api/attempts?limit=5"
Invoke-RestMethod https://api.cybattack.ru/api/blocked-ips
```

## Адреса web-интерфейса

- Обзор системы: `https://api.cybattack.ru/index.html`
- Оперативная панель: `https://api.cybattack.ru/monitor.html`
- Аналитика: `https://api.cybattack.ru/analytics.html`
- Документация API: `https://api.cybattack.ru/docs`

## Запуск desktop-клиента из исходников

```powershell
$env:CYBER_VIS_API_BASE="https://api.cybattack.ru/"
python .\cyber-vis\desktop_app.py
```

## Запуск desktop-клиента как exe

```powershell
C:\Users\user\Desktop\Cyber Vis Desktop.exe
```

## Запуск чтения журнала авторизации

```powershell
docker compose -f compose.yaml exec -T api python /app/cyber-vis/log_watcher.py --file /app/cyber-vis/auth.log --api-base http://127.0.0.1:8000 --log-source linux_auth --once
```

