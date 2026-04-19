(() => {
    const apiBase = typeof window.CYBER_VIS_API_BASE !== "undefined"
        ? window.CYBER_VIS_API_BASE.replace(/\/$/, "")
        : `${location.protocol}//${location.host}`;

    const byId = (id) => document.getElementById(id);
    const numberFormat = new Intl.NumberFormat("ru-RU");

    const metricBindings = {
        total_attempts: "cardTotalAttempts",
        successful: "cardSuccessfulAttempts",
        failed: "cardFailedAttempts",
        high_severity: "cardHighSeverity",
        unique_users: "cardUniqueUsers",
        unique_ips: "cardUniqueIps",
        log_sources: "cardLogSources",
        last_hour: "cardLastHour",
        last_10_min: "cardLastTenMinutes",
    };

    const setText = (id, value) => {
        const element = byId(id);
        if (element) {
            element.textContent = value;
        }
    };

    const formatNumber = (value) => numberFormat.format(Number(value || 0));

    const setStatus = (state, text) => {
        const badge = byId("apiStatus");
        if (!badge) {
            return;
        }

        badge.className = `status-pill ${state}`;
        badge.textContent = text;
    };

    const buildSummaryHint = (stats) => {
        if ((stats.high_severity ?? 0) > 0) {
            return "Зафиксированы события повышенного риска. Начни с карточки «Высокая критичность», там собран сфокусированный разбор.";
        }

        if ((stats.failed ?? 0) > (stats.successful ?? 0)) {
            return "Сейчас ошибок авторизации больше, чем успешных входов. Удобнее всего проверить страницы «Неудачные события» и «Уникальные IP».";
        }

        if ((stats.log_sources ?? 0) > 1) {
            return "Данные приходят из нескольких источников. Для спокойной проверки открой карточку «Источники журналов».";
        }

        return "Главный экран показывает основные показатели системы. Для подробного просмотра открой нужный аналитический раздел.";
    };

    const updateStats = (stats) => {
        Object.entries(metricBindings).forEach(([metric, elementId]) => {
            setText(elementId, formatNumber(stats[metric]));
        });

        setText("heroUniqueUsers", formatNumber(stats.unique_users));
        setText("heroLastTenMinutes", formatNumber(stats.last_10_min));
        setText("heroHighSeverity", formatNumber(stats.high_severity));
        setText("summaryHint", buildSummaryHint(stats));

        const lastUpdate = new Date().toLocaleString("ru-RU");
        setText("lastUpdate", lastUpdate);
        setText("heroLastUpdate", lastUpdate);
    };

    const fetchJson = async (path) => {
        const response = await fetch(`${apiBase}${path}`);
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}`);
        }
        return response.json();
    };

    const loadSummary = async () => {
        try {
            const payload = await fetchJson("/api/stats");
            if (payload.success) {
                updateStats(payload.data || {});
                setStatus("online", "Сервер данных доступен");
            } else {
                setStatus("offline", "Сервер данных вернул ошибку");
            }
        } catch (error) {
            console.error("Ошибка загрузки сводки:", error);
            setStatus("offline", "Сервер данных недоступен");
            setText("summaryHint", "Не удалось обновить данные. При необходимости открой оперативную панель и проверь состояние backend.");
        }
    };

    window.addEventListener("load", () => {
        setStatus("", "Проверяю соединение...");
        loadSummary();
        const refreshButton = byId("refreshButton");
        if (refreshButton) {
            refreshButton.addEventListener("click", loadSummary);
        }
        setInterval(loadSummary, 15000);
    });
})();
