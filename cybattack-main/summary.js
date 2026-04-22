(() => {
    const apiBase = typeof window.CYBER_VIS_API_BASE !== "undefined"
        ? window.CYBER_VIS_API_BASE.replace(/\/$/, "")
        : `${location.protocol}//${location.host}`;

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

            setStatus("online", "Backend online");
            setText("lastUpdate", new Date().toLocaleString("ru-RU"));
        } catch (error) {
            console.error("Ошибка загрузки сводки:", error);
            setStatus("offline", "Backend offline");
            setText("lastUpdate", "нет данных");
        }
    };

    window.addEventListener("load", () => {
        setStatus("", "Проверяю backend...");
        loadSummary();
        setInterval(loadSummary, 15000);
    });
})();
