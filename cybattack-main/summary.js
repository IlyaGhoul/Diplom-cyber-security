(() => {
    const apiBase = typeof window.CYBER_VIS_API_BASE !== "undefined"
        ? window.CYBER_VIS_API_BASE.replace(/\/$/, "")
        : `${location.protocol}//${location.host}`;
    const displayTimeZone = "Asia/Yekaterinburg";

    const byId = (id) => document.getElementById(id);

    const setText = (id, value) => {
        const element = byId(id);
        if (element) {
            element.textContent = value;
        }
    };

    const setStatus = (state, text) => {
        const badge = byId("apiStatus");
        if (!badge) {
            return;
        }

        badge.className = `status-pill ${state}`.trim();
        badge.textContent = text;
    };

    const bindOverviewParallax = () => {
        window.addEventListener("pointermove", (event) => {
            const x = (event.clientX / window.innerWidth) - 0.5;
            const y = (event.clientY / window.innerHeight) - 0.5;
            document.body.style.setProperty("--tilt-x", x.toFixed(3));
            document.body.style.setProperty("--tilt-y", y.toFixed(3));
            document.body.style.setProperty("--pointer-x", `${Math.round(event.clientX)}px`);
            document.body.style.setProperty("--pointer-y", `${Math.round(event.clientY)}px`);
        });
    };

    const bootOverviewEffects = () => {
        document.body.classList.add("overview-mode");
    };

    const buildSummaryHint = (stats) => {
        if ((stats.high_severity ?? 0) > 0) {
            return "В потоке зафиксированы события повышенного риска.";
        }

        if ((stats.last_10_min ?? 0) > 0) {
            return "Поток активен. Данные обновляются автоматически.";
        }

        return "Обзор синхронизирован с сервером и обновляется автоматически.";
    };

    const updateOverviewTelemetry = (stats = {}, online = true) => {
        setText("overviewStatusWord", online ? "АКТИВНО" : "ОФЛАЙН");
        setText(
            "overviewStatusMeta",
            online
                ? `${stats.last_hour ?? 0} событий за последний час`
                : "Нет связи с сервером"
        );

        setText("overviewEventsValue", online ? (stats.last_10_min ?? 0) : "—");
        setText("overviewRiskValue", online ? (stats.high_severity ?? 0) : "—");
        setText("overviewIpValue", online ? (stats.unique_ips ?? 0) : "—");
        setText("overviewSourceValue", online ? (stats.log_sources ?? 0) : "—");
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
            if (!payload.success) {
                throw new Error("API returned success=false");
            }

            setStatus("online", "Сервер доступен");
            setText("summaryHint", buildSummaryHint(payload.data || {}));
            updateOverviewTelemetry(payload.data || {}, true);
            setText("lastUpdate", new Date().toLocaleString("ru-RU", {
                timeZone: displayTimeZone,
                year: "numeric",
                month: "2-digit",
                day: "2-digit",
                hour: "2-digit",
                minute: "2-digit",
                second: "2-digit",
            }));
        } catch (error) {
            console.error("Ошибка загрузки сводки:", error);
            setStatus("offline", "Сервер недоступен");
            setText("summaryHint", "Главная работает как обзор. Для полного режима нужен сервер.");
            updateOverviewTelemetry({}, false);
        }
    };

    window.addEventListener("load", () => {
        setStatus("", "Проверяю соединение...");
        bootOverviewEffects();
        bindOverviewParallax();
        loadSummary();
        setInterval(loadSummary, 15000);
    });
})();
