(() => {
    const apiBase = typeof window.CYBER_VIS_API_BASE !== "undefined"
        ? window.CYBER_VIS_API_BASE.replace(/\/$/, "")
        : `${location.protocol}//${location.host}`;

    const params = new URLSearchParams(location.search);
    const requestedMetric = params.get("metric") || "total_attempts";
    const numberFormat = new Intl.NumberFormat("ru-RU");
    const displayTimeZone = "Asia/Yekaterinburg";

    const byId = (id) => document.getElementById(id);

    const setText = (id, value) => {
        const element = byId(id);
        if (element) {
            element.textContent = value;
        }
    };

    const escapeHtml = (value) => String(value ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");

    const formatNumber = (value) => numberFormat.format(Number(value || 0));

    const formatDateTime = (value) => {
        if (!value) {
            return "---";
        }
        const parsed = new Date(value);
        return Number.isNaN(parsed.getTime()) ? String(value) : parsed.toLocaleString("ru-RU", {
            timeZone: displayTimeZone,
            year: "numeric",
            month: "2-digit",
            day: "2-digit",
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit",
        });
    };

    const isSuccessful = (attempt) => (
        attempt?.success === true
        || attempt?.success === 1
        || attempt?.success === "1"
    );

    const getSeverityKey = (value) => {
        const normalized = String(value || "unknown").toLowerCase();
        return ["critical", "high", "medium", "low"].includes(normalized) ? normalized : "unknown";
    };

    const formatThreatLabel = (value) => {
        const normalized = getSeverityKey(value);
        const labels = {
            critical: "Критический",
            high: "Высокий",
            medium: "Средний",
            low: "Низкий",
            unknown: "Не указан",
        };
        return labels[normalized] || "Не указан";
    };

    const formatAttackTypeLabel = (value) => {
        const labels = {
            successful_login: "Успешный вход",
            failed_login: "Ошибка авторизации",
            brute_force: "Перебор паролей",
            password_spraying: "Распыление паролей",
            account_enumeration: "Перебор учетных записей",
        };
        return labels[value] || value || "Событие безопасности";
    };

    const formatClientType = (value) => {
        const labels = {
            desktop: "настольный клиент",
            log_agent: "агент журнала",
            web: "веб-клиент",
        };
        return labels[value] || value || "не указано";
    };

    const formatLogSource = (value) => {
        const labels = {
            api_login: "API авторизации",
            manual_test: "Ручной тест",
            log_ingest: "Импорт журнала",
            windows_security: "Windows Security",
            linux_auth: "Linux auth",
        };
        return labels[value] || value || "неизвестный источник";
    };

    const formatLocation = (attempt) => {
        const parts = [attempt?.city, attempt?.country].filter(Boolean);
        return parts.length > 0 ? parts.join(", ") : "Локация не определена";
    };

    const toneFromAttempt = (attempt) => {
        if (isSuccessful(attempt)) {
            return "success";
        }
        const severity = getSeverityKey(attempt?.threat_level);
        if (severity === "critical" || severity === "high") {
            return "danger";
        }
        if (severity === "medium") {
            return "warning";
        }
        return "accent";
    };

    const withinLastMinutes = (attempt, minutes) => {
        const date = new Date(attempt?.attempt_time || attempt?.timestamp || attempt?.created_at || 0);
        if (Number.isNaN(date.getTime())) {
            return false;
        }
        return (Date.now() - date.getTime()) <= minutes * 60 * 1000;
    };

    const createItem = ({
        title,
        value = "",
        meta = "",
        text = "",
        badges = [],
        tone = "accent",
    }) => ({
        title,
        value,
        meta,
        text,
        badges,
        tone,
    });

    const buildEventItem = (attempt) => createItem({
        title: attempt.username || "Неизвестный пользователь",
        value: isSuccessful(attempt) ? "Успех" : formatThreatLabel(attempt.threat_level),
        meta: [
            formatDateTime(attempt.attempt_time || attempt.timestamp || attempt.created_at),
            attempt.ip_address || "---",
            formatLocation(attempt),
        ].filter(Boolean).join(" • "),
        text: attempt.reason || formatAttackTypeLabel(attempt.attack_type),
        badges: [
            { text: formatAttackTypeLabel(attempt.attack_type) },
            { text: formatClientType(attempt.client_type) },
            { text: formatLogSource(attempt.log_source) },
        ],
        tone: toneFromAttempt(attempt),
    });

    const buildIpItem = (item) => createItem({
        title: item.ip_address || "---",
        value: `${formatNumber(item.failed_events ?? item.count ?? 0)}`,
        meta: [
            [item.city, item.country].filter(Boolean).join(", ") || "Локация не определена",
            item.last_seen ? `Последнее событие: ${formatDateTime(item.last_seen)}` : null,
        ].filter(Boolean).join(" • "),
        text: `Неудачных событий: ${formatNumber(item.failed_events ?? 0)}. Целевых аккаунтов: ${formatNumber(item.targeted_accounts ?? item.source_ips ?? 0)}. Высокий риск: ${formatNumber(item.high_severity_events ?? 0)}.`,
        badges: [
            { text: "IP", className: "mono" },
            { text: item.ip_address || "---", className: "mono" },
        ],
        tone: "danger",
    });

    const buildAccountItem = (item) => createItem({
        title: item.username || "неизвестно",
        value: `${formatNumber(item.total_events ?? item.failed_events ?? 0)}`,
        meta: item.last_seen ? `Последнее событие: ${formatDateTime(item.last_seen)}` : "Учетная запись из аналитической выборки",
        text: `Успешных входов: ${formatNumber(item.successful_events ?? 0)}. Неудачных событий: ${formatNumber(item.failed_events ?? 0)}. IP-источников: ${formatNumber(item.source_ips ?? 0)}.`,
        badges: [
            { text: "Аккаунт" },
            { text: item.username || "неизвестно" },
        ],
        tone: "violet",
    });

    const buildSourceItem = (item) => createItem({
        title: formatLogSource(item.source),
        value: `${formatNumber(item.count ?? 0)}`,
        meta: "Количество записей из этого источника",
        text: "Показывает, откуда именно приходит журналирование и какие каналы сейчас активнее остальных.",
        badges: [
            { text: item.source || "source" },
            { text: "Источник журнала" },
        ],
        tone: "accent",
    });

    const buildAttackTypeItem = (item) => createItem({
        title: item.label || formatAttackTypeLabel(item.key),
        value: `${formatNumber(item.count ?? 0)}`,
        meta: "Распределение по типам событий",
        text: "Сводка помогает быстро понять, какой сценарий сейчас преобладает в потоке данных.",
        badges: [
            { text: item.key || "attack" },
        ],
        tone: "warning",
    });

    const buildBlockedItem = (item) => createItem({
        title: item.ip_address || "---",
        value: item.is_permanent ? "Постоянно" : "Временно",
        meta: item.blocked_until ? `До ${formatDateTime(item.blocked_until)}` : "Блокировка без срока",
        text: item.reason || "Причина блокировки не указана",
        badges: [
            { text: "Блокировка", className: "danger" },
            { text: item.ip_address || "---", className: "mono" },
        ],
        tone: "danger",
    });

    const emptyItem = (title, text) => createItem({
        title,
        meta: "Сейчас для этого раздела нет подходящих записей",
        text,
        badges: [],
        tone: "accent",
    });

    const normalizeList = (items, fallbackTitle, fallbackText) => (
        Array.isArray(items) && items.length > 0
            ? items
            : [emptyItem(fallbackTitle, fallbackText)]
    );

    const pickTopItem = (items, field = "count") => (
        Array.isArray(items) && items.length > 0
            ? [...items].sort((left, right) => Number(right?.[field] ?? 0) - Number(left?.[field] ?? 0))[0]
            : null
    );

    const buildInsights = (metricKey, data) => {
        const topAttackType = pickTopItem(data.chart?.attack_types, "count");
        const topSource = pickTopItem(data.analytics?.log_sources, "count");
        const topIp = pickTopItem(data.analytics?.top_attacker_ips, "failed_events");
        const topAccount = pickTopItem(data.analytics?.top_targeted_accounts, "total_events");

        const insight = (label, value) => ({
            label,
            value: value || "нет данных",
        });

        const topAttackLabel = topAttackType
            ? (topAttackType.label || formatAttackTypeLabel(topAttackType.key))
            : null;
        const topSourceLabel = topSource ? formatLogSource(topSource.source) : null;
        const topIpLabel = topIp ? topIp.ip_address : null;
        const topAccountLabel = topAccount ? topAccount.username : null;

        switch (metricKey) {
        case "successful":
            return [
                insight("Главный вывод", `${formatNumber(data.stats.successful)} успешных входов в текущей выборке`),
                insight("Чаще всего фигурирует", topAccountLabel),
                insight("Источник данных", topSourceLabel),
            ];
        case "failed":
            return [
                insight("Главный вывод", `${formatNumber(data.stats.failed)} неудачных событий требуют внимания`),
                insight("Наиболее активный IP", topIpLabel),
                insight("Высокий риск", `${formatNumber(data.stats.high_severity)} событий высокого риска`),
            ];
        case "high_severity":
            return [
                insight("Главный вывод", `${formatNumber(data.stats.high_severity)} событий классифицированы как high или critical`),
                insight("Риск чаще всего связан с", topAttackLabel),
                insight("Подозрительный источник", topIpLabel),
            ];
        case "unique_users":
            return [
                insight("Главный вывод", `${formatNumber(data.stats.unique_users)} учетных записей попали в поток данных`),
                insight("Чаще всего фигурирует", topAccountLabel),
                insight("Наиболее активный журнал", topSourceLabel),
            ];
        case "unique_ips":
            return [
                insight("Главный вывод", `${formatNumber(data.stats.unique_ips)} IP-источников зафиксировано в выборке`),
                insight("Наиболее активный IP", topIpLabel),
                insight("Связанный риск", `${formatNumber(data.stats.high_severity)} событий высокого риска`),
            ];
        case "log_sources":
            return [
                insight("Главный вывод", `${formatNumber(data.stats.log_sources)} источников журналов участвуют в текущей картине`),
                insight("Доминирующий журнал", topSourceLabel),
                insight("Частый тип события", topAttackLabel),
            ];
        case "last_hour":
            return [
                insight("Главный вывод", `${formatNumber(data.stats.last_hour)} событий попали в окно последнего часа`),
                insight("Самый свежий фокус", `${formatNumber(data.stats.last_10_min)} событий за последние 10 минут`),
                insight("Связанная реакция", `${formatNumber((data.blockedIps || []).length)} активных блокировок`),
            ];
        case "last_10_min":
            return [
                insight("Главный вывод", `${formatNumber(data.stats.last_10_min)} событий попали в короткий интервал наблюдения`),
                insight("Наиболее активный IP", topIpLabel),
                insight("Защитная реакция", `${formatNumber((data.blockedIps || []).length)} активных блокировок`),
            ];
        case "total_attempts":
        default:
            return [
                insight("Главный вывод", `${formatNumber(data.stats.total_attempts)} событий участвуют в общем потоке`),
                insight("Доминирующий тип", topAttackLabel),
                insight("Наиболее активный журнал", topSourceLabel),
            ];
        }
    };

    const metricDefinitions = {
        total_attempts: {
            eyebrow: "Раздел / Все события",
            title: "Как выглядит общий поток событий безопасности?",
            description: "Страница собирает свежие записи из базы и показывает, как распределяются события по типам атак.",
            value: (data) => data.stats.total_attempts,
            caption: "Всего записей сейчас находится в базе мониторинга.",
            support: (data) => [
                { label: "Успешные", value: data.stats.successful, tone: "success" },
                { label: "Неудачные", value: data.stats.failed, tone: "danger" },
                { label: "За последний час", value: data.stats.last_hour, tone: "accent" },
                { label: "Высокий риск", value: data.stats.high_severity, tone: "warning" },
            ],
            primary: (data) => ({
                title: "Последние события",
                description: "Свежие записи из журнала для общего обзора событий безопасности.",
                items: normalizeList(
                    data.attempts.slice(0, 10).map(buildEventItem),
                    "События не найдены",
                    "В API нет записей для отображения."
                ),
            }),
            secondary: (data) => ({
                title: "Структура по типам атак",
                description: "Распределение доминирующих сценариев в текущем потоке событий.",
                items: normalizeList(
                    (data.chart.attack_types || []).slice(0, 8).map(buildAttackTypeItem),
                    "Типы атак пока не определены",
                    "API еще не вернул классификацию по типам атак."
                ),
            }),
            note: "Если потребуется интерактивная карта, поток событий и блокировки в одном рабочем режиме, открой оперативную панель по кнопке сверху.",
        },
        successful: {
            eyebrow: "Раздел / Успешные входы",
            title: "Какие успешные входы доминируют в текущей выборке?",
            description: "Здесь собраны успешные входы и связанные учетные записи, чтобы можно было быстро проверить легитимность доступа.",
            value: (data) => data.stats.successful,
            caption: "Количество успешных событий в текущем наборе данных.",
            support: (data) => [
                { label: "Всего событий", value: data.stats.total_attempts, tone: "accent" },
                { label: "Уникальные пользователи", value: data.stats.unique_users, tone: "violet" },
                { label: "За 10 минут", value: data.stats.last_10_min, tone: "success" },
                { label: "Источники логов", value: data.stats.log_sources, tone: "accent" },
            ],
            primary: (data) => ({
                title: "Последние успешные входы",
                description: "Удобная выборка для быстрой проверки, кто именно успешно прошел аутентификацию.",
                items: normalizeList(
                    data.attempts.filter(isSuccessful).slice(0, 10).map(buildEventItem),
                    "Успешных входов в выборке нет",
                    "В последних записях пока не найдено успешных событий."
                ),
            }),
            secondary: (data) => ({
                title: "Связанные учетные записи",
                description: "Какие учетные записи чаще всего встречаются в аналитических данных.",
                items: normalizeList(
                    (data.analytics.top_targeted_accounts || [])
                        .filter((item) => Number(item.successful_events ?? 0) > 0 || Number(item.total_events ?? 0) > 0)
                        .slice(0, 8)
                        .map(buildAccountItem),
                    "Учетные записи не собраны",
                    "Аналитика по аккаунтам пока не вернула данные."
                ),
            }),
            note: "Если нужно увидеть также неудачные попытки рядом, открой раздел «Неудачные события» в аналитике.",
        },
        failed: {
            eyebrow: "Раздел / Неудачные события",
            title: "Где сосредоточены ошибки авторизации и инциденты?",
            description: "Эта страница выделяет неуспешные входы и показывает IP-источники, с которыми стоит работать в первую очередь.",
            value: (data) => data.stats.failed,
            caption: "Количество неудачных и подозрительных событий.",
            support: (data) => [
                { label: "Высокий риск", value: data.stats.high_severity, tone: "warning" },
                { label: "Уникальные IP", value: data.stats.unique_ips, tone: "danger" },
                { label: "За последний час", value: data.stats.last_hour, tone: "accent" },
                { label: "За 10 минут", value: data.stats.last_10_min, tone: "danger" },
            ],
            primary: (data) => ({
                title: "Последние неудачные события",
                description: "Свежая выборка, чтобы быстро понять причину отказов и подозрительных действий.",
                items: normalizeList(
                    data.attempts.filter((attempt) => !isSuccessful(attempt)).slice(0, 10).map(buildEventItem),
                    "Неудачных событий в выборке нет",
                    "В последних записях не найдено ошибок авторизации."
                ),
            }),
            secondary: (data) => ({
                title: "Самые активные IP",
                description: "Источник неудачных событий, на который стоит обратить внимание в первую очередь.",
                items: normalizeList(
                    (data.analytics.top_attacker_ips || []).slice(0, 8).map(buildIpItem),
                    "Атакующие IP пока не выявлены",
                    "В аналитике пока нет адресов с выраженной активностью."
                ),
            }),
            note: "Для просмотра карты и живой ленты событий используй оперативную панель.",
        },
        high_severity: {
            eyebrow: "Раздел / Высокая критичность",
            title: "Где проявляются события повышенного риска?",
            description: "Эта страница оставляет только критичные и высокорисковые записи, чтобы разбирать инциденты без шума.",
            value: (data) => data.stats.high_severity,
            caption: "Сколько событий backend классифицировал как high или critical.",
            support: (data) => [
                { label: "Неудачные события", value: data.stats.failed, tone: "danger" },
                { label: "Хостильные IP", value: data.stats.hostile_ips ?? 0, tone: "warning" },
                { label: "Уникальные IP", value: data.stats.unique_ips, tone: "danger" },
                { label: "За последний час", value: data.stats.last_hour, tone: "accent" },
            ],
            primary: (data) => ({
                title: "Критичные записи",
                description: "Фокусированный список событий, которым стоит уделить внимание в первую очередь.",
                items: normalizeList(
                    data.attempts
                        .filter((attempt) => ["critical", "high"].includes(getSeverityKey(attempt.threat_level)))
                        .slice(0, 10)
                        .map(buildEventItem),
                    "Критичных событий в выборке нет",
                    "В последних записях не найдено событий уровней high и critical."
                ),
            }),
            secondary: (data) => ({
                title: "IP с высоким риском",
                description: "Краткая витрина IP-источников, связанных с опасными событиями.",
                items: normalizeList(
                    (data.analytics.top_attacker_ips || [])
                        .filter((item) => Number(item.high_severity_events ?? 0) > 0)
                        .slice(0, 8)
                        .map(buildIpItem),
                    "IP высокого риска пока не найдены",
                    "Сейчас аналитика не вернула адресов с high severity."
                ),
            }),
            note: "Это самый удобный аналитический раздел для демонстрации инцидентного режима в дипломной презентации.",
        },
        unique_users: {
            eyebrow: "Раздел / Учетные записи",
            title: "Какие учетные записи фигурируют чаще всего?",
            description: "Страница показывает, какие аккаунты чаще попадают в поток событий и как по ним распределяются попытки доступа.",
            value: (data) => data.stats.unique_users,
            caption: "Сколько разных учетных записей встречается в наборе данных.",
            support: (data) => [
                { label: "Успешные входы", value: data.stats.successful, tone: "success" },
                { label: "Неудачные события", value: data.stats.failed, tone: "danger" },
                { label: "Уникальные IP", value: data.stats.unique_ips, tone: "accent" },
                { label: "Источники логов", value: data.stats.log_sources, tone: "violet" },
            ],
            primary: (data) => ({
                title: "Целевые учетные записи",
                description: "Какие имена пользователей чаще всего появляются в журнале.",
                items: normalizeList(
                    (data.analytics.top_targeted_accounts || []).slice(0, 8).map(buildAccountItem),
                    "Аккаунты пока не собраны",
                    "Аналитические данные еще не вернули список пользователей."
                ),
            }),
            secondary: (data) => ({
                title: "Последние события по аккаунтам",
                description: "Реальные записи, в которых участвовали учетные записи из базы.",
                items: normalizeList(
                    data.attempts
                        .filter((attempt) => Boolean(attempt.username))
                        .slice(0, 10)
                        .map(buildEventItem),
                    "Событий по аккаунтам пока нет",
                    "В выборке не нашлось событий с именем пользователя."
                ),
            }),
            note: "Этот аналитический раздел удобно использовать, когда нужно показать разбор по субъектам доступа, а не по IP.",
        },
        unique_ips: {
            eyebrow: "Раздел / IP-источники",
            title: "Откуда идет активность по IP-источникам?",
            description: "Здесь собраны IP-источники и связанные события, чтобы быстро понять, откуда именно приходит активность.",
            value: (data) => data.stats.unique_ips,
            caption: "Количество уникальных адресов в потоке событий.",
            support: (data) => [
                { label: "Неудачные события", value: data.stats.failed, tone: "danger" },
                { label: "Высокий риск", value: data.stats.high_severity, tone: "warning" },
                { label: "За 10 минут", value: data.stats.last_10_min, tone: "accent" },
                { label: "Блокировки", value: (data.blockedIps || []).length, tone: "danger" },
            ],
            primary: (data) => ({
                title: "Самые активные IP",
                description: "Фокус на адресах, которые чаще фигурируют в аналитике и неудачных событиях.",
                items: normalizeList(
                    (data.analytics.top_attacker_ips || []).slice(0, 8).map(buildIpItem),
                    "IP-источники пока не выделены",
                    "В аналитике пока нет выраженных лидеров по IP."
                ),
            }),
            secondary: (data) => ({
                title: "Последние события по IP",
                description: "Короткая лента свежих записей, где важно именно поле адреса.",
                items: normalizeList(
                    data.attempts
                        .filter((attempt) => Boolean(attempt.ip_address))
                        .slice(0, 10)
                        .map(buildEventItem),
                    "Свежих событий по IP нет",
                    "В выборке не найдено записей с IP-адресами."
                ),
            }),
            note: "Если нужен полный географический ракурс, открой большой монитор с картой.",
        },
        log_sources: {
            eyebrow: "Раздел / Источники журналов",
            title: "Какие журналы сейчас формируют картину?",
            description: "Показывает, какие каналы журналирования сейчас дают данные и как выглядит поток с их стороны.",
            value: (data) => data.stats.log_sources,
            caption: "Количество различных источников логов в текущих данных backend.",
            support: (data) => [
                { label: "Всего событий", value: data.stats.total_attempts, tone: "accent" },
                { label: "Успешные входы", value: data.stats.successful, tone: "success" },
                { label: "Неудачные события", value: data.stats.failed, tone: "danger" },
                { label: "Уникальные IP", value: data.stats.unique_ips, tone: "violet" },
            ],
            primary: (data) => ({
                title: "Сводка по источникам",
                description: "Какие источники сейчас сильнее всего влияют на картину мониторинга.",
                items: normalizeList(
                    (data.analytics.log_sources || []).slice(0, 8).map(buildSourceItem),
                    "Источники журналов не найдены",
                    "Аналитика еще не вернула ни одного источника."
                ),
            }),
            secondary: (data) => ({
                title: "Последние события с источниками",
                description: "Примеры реальных записей с указанием источника и сервиса.",
                items: normalizeList(
                    data.attempts
                        .filter((attempt) => Boolean(attempt.log_source))
                        .slice(0, 10)
                        .map(buildEventItem),
                    "События по источникам не найдены",
                    "В текущей выборке не оказалось событий с полем log_source."
                ),
            }),
            note: "Этот раздел особенно полезен для описания архитектуры дипломного комплекса и каналов поступления данных.",
        },
        last_hour: {
            eyebrow: "Раздел / Последний час",
            title: "Что происходило за последний час?",
            description: "Концентрация только на самой свежей активности, чтобы не просматривать весь массив данных вручную.",
            value: (data) => data.stats.last_hour,
            caption: "Количество событий за последние 60 минут.",
            support: (data) => [
                { label: "За 10 минут", value: data.stats.last_10_min, tone: "warning" },
                { label: "Высокий риск", value: data.stats.high_severity, tone: "danger" },
                { label: "Неудачные события", value: data.stats.failed, tone: "accent" },
                { label: "Успешные входы", value: data.stats.successful, tone: "success" },
            ],
            primary: (data) => ({
                title: "Свежие события",
                description: "Записи, попавшие в окно последних 60 минут.",
                items: normalizeList(
                    data.attempts
                        .filter((attempt) => withinLastMinutes(attempt, 60))
                        .slice(0, 10)
                        .map(buildEventItem),
                    "Свежих записей в выборке нет",
                    "Если счетчик не равен нулю, значит свежие события есть, но они не попали в последние загруженные записи."
                ),
            }),
            secondary: (data) => ({
                title: "Сопутствующие блокировки",
                description: "Полезный контекст, если за последний час система успела применить защитные меры.",
                items: normalizeList(
                    (data.blockedIps || []).slice(0, 8).map(buildBlockedItem),
                    "Блокировок за выборку нет",
                    "Активные блокировки сейчас не отображаются."
                ),
            }),
            note: "Этот аналитический раздел хорошо подходит для демонстрации текущей активности системы в реальном времени.",
        },
        last_10_min: {
            eyebrow: "Раздел / Последние 10 минут",
            title: "Что происходит в последние 10 минут?",
            description: "Самый компактный оперативный режим: только текущий короткий интервал и связанные защитные реакции.",
            value: (data) => data.stats.last_10_min,
            caption: "Количество событий, попавших в окно последних десяти минут.",
            support: (data) => [
                { label: "За последний час", value: data.stats.last_hour, tone: "accent" },
                { label: "Высокий риск", value: data.stats.high_severity, tone: "danger" },
                { label: "Блокировки", value: (data.blockedIps || []).length, tone: "warning" },
                { label: "Уникальные IP", value: data.stats.unique_ips, tone: "violet" },
            ],
            primary: (data) => ({
                title: "Мгновенная активность",
                description: "Только события, которые относятся к самому короткому временному окну.",
                items: normalizeList(
                    data.attempts
                        .filter((attempt) => withinLastMinutes(attempt, 10))
                        .slice(0, 10)
                        .map(buildEventItem),
                    "За последние 10 минут в выборке нет записей",
                    "Если счетчик сверху больше нуля, стоит открыть оперативную панель и посмотреть более длинную живую ленту."
                ),
            }),
            secondary: (data) => ({
                title: "Активные блокировки",
                description: "Что система уже успела ограничить в ответ на текущую активность.",
                items: normalizeList(
                    (data.blockedIps || []).slice(0, 8).map(buildBlockedItem),
                    "Активных блокировок нет",
                    "Система пока не зафиксировала действующих блокировок."
                ),
            }),
            note: "Эта страница лучше всего показывает оперативный срез потока событий за последние десять минут.",
        },
    };

    const currentMetric = metricDefinitions[requestedMetric] ? requestedMetric : "total_attempts";

    const renderSupportGrid = (items) => {
        const container = byId("supportGrid");
        if (!container) {
            return;
        }

        container.innerHTML = items.map((item) => `
            <div class="support-card">
                <span class="support-label">${escapeHtml(item.label)}</span>
                <span class="support-value">${escapeHtml(formatNumber(item.value))}</span>
            </div>
        `).join("");
    };

    const renderInsights = (items) => {
        const container = byId("insightGrid");
        if (!container) {
            return;
        }

        container.innerHTML = items.map((item) => `
            <div class="insight-card">
                <span class="insight-label">${escapeHtml(item.label)}</span>
                <span class="insight-value">${escapeHtml(item.value)}</span>
            </div>
        `).join("");
    };

    const renderList = (containerId, items) => {
        const container = byId(containerId);
        if (!container) {
            return;
        }

        if (!Array.isArray(items) || items.length === 0) {
            container.innerHTML = '<div class="empty-state">Нет данных для отображения.</div>';
            return;
        }

        container.innerHTML = items.map((item) => `
            <article class="detail-item tone-${escapeHtml(item.tone || "accent")}">
                <div class="detail-item-head">
                    <div class="detail-item-title">${escapeHtml(item.title)}</div>
                    ${item.value ? `<div class="detail-item-value">${escapeHtml(item.value)}</div>` : ""}
                </div>
                ${item.meta ? `<div class="detail-item-meta">${escapeHtml(item.meta)}</div>` : ""}
                ${item.text ? `<div class="detail-item-text">${escapeHtml(item.text)}</div>` : ""}
                ${Array.isArray(item.badges) && item.badges.length > 0 ? `
                    <div class="chip-row">
                        ${item.badges.map((badge) => `
                            <span class="chip ${escapeHtml(badge.className || "")}">${escapeHtml(badge.text || badge)}</span>
                        `).join("")}
                    </div>
                ` : ""}
            </article>
        `).join("");
    };

    const setStatus = (state, text) => {
        const badge = byId("detailStatus");
        if (!badge) {
            return;
        }

        badge.className = `status-pill ${state}`;
        badge.textContent = text;
    };

    const fetchJson = async (path, fallback) => {
        try {
            const response = await fetch(`${apiBase}${path}`);
            if (!response.ok) {
                throw new Error(`HTTP ${response.status}`);
            }
            const payload = await response.json();
            return {
                data: payload.success ? payload.data : fallback,
                ok: payload.success === true,
            };
        } catch (error) {
            console.error(`Ошибка загрузки ${path}:`, error);
            return {
                data: fallback,
                ok: false,
            };
        }
    };

    const renderPage = (data) => {
        const config = metricDefinitions[currentMetric];
        const primary = config.primary(data);
        const secondary = config.secondary(data);

        setText("metricEyebrow", config.eyebrow);
        setText("metricTitle", config.title);
        setText("metricDescription", config.description);
        setText("metricValue", formatNumber(config.value(data)));
        setText("metricCaption", config.caption);
        setText("primaryTitle", primary.title);
        setText("primaryDescription", primary.description);
        setText("secondaryTitle", secondary.title);
        setText("secondaryDescription", secondary.description);
        setText("detailLastUpdate", new Date().toLocaleString("ru-RU", {
            timeZone: displayTimeZone,
            year: "numeric",
            month: "2-digit",
            day: "2-digit",
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit",
        }));
        setText("metricNote", config.note);

        renderSupportGrid(config.support(data));
        renderInsights(buildInsights(currentMetric, data));
        renderList("primaryList", primary.items);
        renderList("secondaryList", secondary.items);
        document.title = `${config.title} — Cyber Vis`;
    };

    const loadMetricPage = async () => {
        setStatus("", "Загружаю данные...");

        const [statsResult, attemptsResult, blockedIpsResult, analyticsResult, chartResult] = await Promise.all([
            fetchJson("/api/stats", {}),
            fetchJson("/api/attempts?limit=40", []),
            fetchJson("/api/blocked-ips", []),
            fetchJson("/api/analytics/summary?limit=10", {
                log_sources: [],
                severity_breakdown: [],
                top_attacker_ips: [],
                top_targeted_accounts: [],
            }),
            fetchJson("/api/chart_data", {
                attack_types: [],
            }),
        ]);

        const hasErrors = [statsResult, attemptsResult, blockedIpsResult, analyticsResult, chartResult]
            .some((result) => result.ok !== true);

        renderPage({
            stats: statsResult.data,
            attempts: attemptsResult.data,
            blockedIps: blockedIpsResult.data,
            analytics: analyticsResult.data,
            chart: chartResult.data,
        });

        if (hasErrors) {
            setStatus("offline", "Часть данных временно недоступна");
            const noteElement = byId("metricNote");
            if (noteElement) {
                noteElement.textContent = `${noteElement.textContent} Часть источников сейчас недоступна, поэтому раздел показан с резервными значениями.`;
            }
            return;
        }

        setStatus("online", "Детали обновлены");
    };

    const bindNavigation = () => {
        const refreshButton = byId("detailRefresh");
        if (refreshButton) {
            refreshButton.addEventListener("click", loadMetricPage);
        }
    };

    window.addEventListener("load", () => {
        bindNavigation();
        loadMetricPage();
        setInterval(loadMetricPage, 20000);
    });
})();
