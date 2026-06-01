(() => {
    const apiBase = typeof window.CYBER_VIS_API_BASE !== "undefined"
        ? window.CYBER_VIS_API_BASE.replace(/\/$/, "")
        : `${location.protocol}//${location.host}`;
    const wsUrl = typeof window.CYBER_VIS_WS_URL !== "undefined"
        ? window.CYBER_VIS_WS_URL
        : (location.protocol === "https:"
            ? `wss://${location.host}/ws/monitor`
            : `ws://${location.host}/ws/monitor`);
    const displayTimeZone = "Asia/Yekaterinburg";
    const displayDateTimeOptions = {
        timeZone: displayTimeZone,
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
    };
    const displayTimeOptions = {
        timeZone: displayTimeZone,
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
    };

    let ws = null;
    let totalChart = null;
    let reconnectTimer = null;
    let chartRefreshTimer = null;
    let statsRefreshTimer = null;
    let attemptsRefreshTimer = null;
    let blockedRefreshTimer = null;
    let analyticsRefreshTimer = null;

    let liveAttempts = [];
    let recentAttempts = [];
    let blockedIps = [];
    let liveAttemptsPage = 1;
    let recentAttemptsPage = 1;
    let blockedIpsPage = 1;
    let recentAttemptsTotal = 0;
    let latestStats = null;
    let latestAnalyticsSummary = null;
    let isSocketConnected = false;

    const maxLiveAttempts = 20;
    const maxRecentAttempts = 20;
    const liveAttemptsPageSize = 3;
    const recentAttemptsPageSize = 5;
    const blockedIpsPageSize = 3;
    const monitorEventCategory = "authentication";
    const defaultAttemptFilters = Object.freeze({
        username: "",
        ipAddress: "",
        attackType: "",
        threatLevel: "",
        minutes: ""
    });
    let attemptFilters = { ...defaultAttemptFilters };

    const countryLabels = {
        Netherlands: "Нидерланды",
        "The Netherlands": "Нидерланды",
        Russia: "Россия",
        "Russian Federation": "Россия",
        "United States": "США",
        "United States of America": "США",
        Germany: "Германия",
        France: "Франция",
        "United Kingdom": "Великобритания",
        Poland: "Польша",
        Finland: "Финляндия",
        Sweden: "Швеция",
        China: "Китай",
        India: "Индия",
        Brazil: "Бразилия",
        Canada: "Канада",
        Japan: "Япония",
        "South Korea": "Южная Корея",
        Turkey: "Турция",
        Ukraine: "Украина",
        Kazakhstan: "Казахстан",
        "Republic of Lithuania": "Литва",
        "Неизвестно": "Неизвестно",
        "Локальное": "Локальное"
    };

    const logSourceLabels = {
        api_login: "API авторизации",
        manual_test: "Ручной тест",
        log_ingest: "Импорт журнала",
        windows_security: "Журнал Windows Security",
        linux_auth: "Журнал Linux auth"
    };

    const clientTypeLabels = {
        desktop: "настольный клиент",
        log_agent: "агент журнала",
        web: "веб-клиент"
    };

    const attackTypeLabels = {
        successful_login: "Успешный вход",
        failed_login: "Ошибка авторизации",
        brute_force: "Перебор паролей",
        password_spraying: "Распыление паролей",
        account_enumeration: "Перебор пользователей",
    };

    const attackTypeColors = {
        successful_login: "#22c55e",
        failed_login: "#ef4444",
        brute_force: "#f97316",
        password_spraying: "#ec4899",
        account_enumeration: "#8b5cf6",
    };

    const authenticationAttackTypes = new Set([
        "successful_login",
        "failed_login",
        "brute_force",
        "password_spraying",
        "account_enumeration",
    ]);

    const severityLabels = {
        critical: "Критический",
        high: "Высокий",
        medium: "Средний",
        low: "Низкий",
        unknown: "Неизвестно"
    };

    const intervalLabels = {
        15: "последние 15 минут",
        60: "последний час",
        360: "последние 6 часов",
        1440: "последние сутки"
    };

    const byId = (id) => document.getElementById(id);

    const normalizeFilterValue = (value) => String(value ?? "").trim();

    const normalizeMinutesFilter = (value) => {
        const normalized = normalizeFilterValue(value);
        if (!normalized) {
            return "";
        }

        const parsed = Number.parseInt(normalized, 10);
        return Number.isFinite(parsed) && parsed > 0 ? String(parsed) : "";
    };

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

    const safeParseJson = (value) => {
        if (!value) return null;
        if (typeof value === "object") return value;
        if (typeof value !== "string") return null;

        try {
            return JSON.parse(value);
        } catch {
            return null;
        }
    };

    const hasActiveAttemptFilters = () => Object.values(attemptFilters).some(Boolean);

    const buildAttemptFiltersSummary = () => {
        const parts = [];

        if (attemptFilters.username) {
            parts.push(`пользователь: ${attemptFilters.username}`);
        }
        if (attemptFilters.ipAddress) {
            parts.push(`IP: ${attemptFilters.ipAddress}`);
        }
        if (attemptFilters.attackType) {
            parts.push(`тип: ${attackTypeLabels[attemptFilters.attackType] || attemptFilters.attackType}`);
        }
        if (attemptFilters.threatLevel) {
            parts.push(`риск: ${severityLabels[attemptFilters.threatLevel] || attemptFilters.threatLevel}`);
        }
        if (attemptFilters.minutes) {
            parts.push(`интервал: ${intervalLabels[attemptFilters.minutes] || `${attemptFilters.minutes} минут`}`);
        }

        return parts.length > 0
            ? `Активные фильтры: ${parts.join(" • ")}.`
            : "Показываю все события архива.";
    };

    const updateAttemptFiltersSummary = () => {
        setText("attemptFiltersSummary", buildAttemptFiltersSummary());

        const resetButton = byId("attemptFiltersReset");
        if (resetButton) {
            resetButton.disabled = !hasActiveAttemptFilters();
        }
    };

    const readAttemptFiltersFromUi = () => ({
        username: normalizeFilterValue(byId("filterUsername")?.value),
        ipAddress: normalizeFilterValue(byId("filterIpAddress")?.value),
        attackType: normalizeFilterValue(byId("filterAttackType")?.value),
        threatLevel: normalizeFilterValue(byId("filterThreatLevel")?.value).toLowerCase(),
        minutes: normalizeMinutesFilter(byId("filterMinutes")?.value)
    });

    const writeAttemptFiltersToUi = () => {
        const fields = {
            filterUsername: attemptFilters.username,
            filterIpAddress: attemptFilters.ipAddress,
            filterAttackType: attemptFilters.attackType,
            filterThreatLevel: attemptFilters.threatLevel,
            filterMinutes: attemptFilters.minutes
        };

        Object.entries(fields).forEach(([id, value]) => {
            const element = byId(id);
            if (element) {
                element.value = value;
            }
        });
    };

    const buildAttemptsQuery = (limit, offset) => {
        const params = new URLSearchParams({
            limit: String(limit),
            offset: String(offset),
            event_category: monitorEventCategory
        });

        if (attemptFilters.username) {
            params.set("username", attemptFilters.username);
        }
        if (attemptFilters.ipAddress) {
            params.set("ip_address", attemptFilters.ipAddress);
        }
        if (attemptFilters.attackType) {
            params.set("attack_type", attemptFilters.attackType);
        }
        if (attemptFilters.threatLevel) {
            params.set("threat_level", attemptFilters.threatLevel);
        }
        if (attemptFilters.minutes) {
            params.set("minutes", attemptFilters.minutes);
        }

        return `/api/attempts?${params.toString()}`;
    };

    const getRecentAttemptsEmptyText = () => (
        hasActiveAttemptFilters()
            ? "По текущему фильтру событий не найдено."
            : "Событий пока нет"
    );

    const formatDateTime = (value) => {
        if (!value) return "---";
        const parsedDate = new Date(value);
        return Number.isNaN(parsedDate.getTime()) ? String(value) : parsedDate.toLocaleString("ru-RU", displayDateTimeOptions);
    };

    const isAuthenticationAttempt = (attempt) => {
        if (!attempt) {
            return false;
        }

        const eventCategory = String(attempt.event_category || "").toLowerCase();
        if (eventCategory) {
            return eventCategory === monitorEventCategory;
        }

        return authenticationAttackTypes.has(String(attempt.attack_type || "").trim());
    };

    const isAuthenticationBlock = (item) => {
        const reason = String(item?.reason || "").toLowerCase();
        if (!reason) {
            return true;
        }

        const webMarkers = [
            "404",
            "скан",
            "scan",
            "probe",
            "service",
            "сервис",
            "path",
            "пут",
            "request",
            "запрос",
            "web"
        ];

        return !webMarkers.some((marker) => reason.includes(marker));
    };

    const formatTimeOnly = (value) => {
        if (!value) return "--";
        const parsedDate = new Date(value);
        return Number.isNaN(parsedDate.getTime()) ? String(value) : parsedDate.toLocaleTimeString("ru-RU", displayTimeOptions);
    };

    const parseAttemptDate = (attempt) => {
        const parsedDate = new Date(
            attempt?.attempt_time
            || attempt?.timestamp
            || attempt?.created_at
            || 0
        );
        return Number.isNaN(parsedDate.getTime()) ? null : parsedDate;
    };

    const getAttemptKey = (attempt) => {
        if (attempt?.id !== undefined && attempt?.id !== null) {
            return `id:${attempt.id}`;
        }

        return [
            attempt?.event_id || "",
            attempt?.attempt_time || attempt?.timestamp || attempt?.created_at || "",
            attempt?.ip_address || "",
            attempt?.username || "",
            attempt?.attack_type || "",
            attempt?.log_source || "",
            attempt?.reason || ""
        ].join("|");
    };

    const normalizeAttempts = (attempts, limit = maxRecentAttempts) => {
        const unique = new Map();

        (Array.isArray(attempts) ? attempts : []).forEach((attempt) => {
            if (!attempt || !isAuthenticationAttempt(attempt)) {
                return;
            }

            const key = getAttemptKey(attempt);
            if (!unique.has(key)) {
                unique.set(key, attempt);
            }
        });

        return [...unique.values()]
            .sort((left, right) => (parseAttemptDate(right)?.getTime() || 0) - (parseAttemptDate(left)?.getTime() || 0))
            .slice(0, limit);
    };

    const parseBlockedUntil = (value) => {
        if (!value) {
            return null;
        }

        const parsedDate = new Date(value);
        return Number.isNaN(parsedDate.getTime()) ? null : parsedDate;
    };

    const isBlockActive = (item) => {
        if (!item) {
            return false;
        }

        if (item.is_permanent === true || item.is_permanent === 1 || item.is_permanent === "1") {
            return true;
        }

        if (Number.isFinite(Number(item.seconds_remaining))) {
            const receivedAt = Number(item.__receivedAtMs || Date.now());
            const expiresAt = receivedAt + (Number(item.seconds_remaining) * 1000);
            return Date.now() < expiresAt;
        }

        if (!item.blocked_until) {
            return true;
        }

        const blockedUntil = parseBlockedUntil(item.blocked_until);
        return blockedUntil ? blockedUntil.getTime() > Date.now() : true;
    };

    const stampBlockedIps = (items) => {
        const receivedAt = Date.now();
        return (Array.isArray(items) ? items : []).map((item) => ({
            ...item,
            __receivedAtMs: Number(item?.__receivedAtMs || receivedAt),
        }));
    };

    const normalizeBlockedIps = (items) => {
        const unique = new Map();

        stampBlockedIps(items).forEach((item) => {
            if (!item?.ip_address || !isBlockActive(item) || !isAuthenticationBlock(item)) {
                return;
            }

            unique.set(item.ip_address, item);
        });

        return [...unique.values()].sort((left, right) => {
            const leftTime = parseBlockedUntil(left?.blocked_until)?.getTime() || 0;
            const rightTime = parseBlockedUntil(right?.blocked_until)?.getTime() || 0;
            return rightTime - leftTime;
        });
    };

    const mergeBlockedIp = (item) => {
        blockedIps = normalizeBlockedIps([{ ...item, __receivedAtMs: Date.now() }, ...blockedIps]);
    };

    const formatLogSource = (source) => logSourceLabels[source] || source || "неизвестно";
    const formatClientType = (clientType) => clientTypeLabels[clientType] || clientType || "неизвестно";
    const formatAttackTypeLabel = (attackType) => attackTypeLabels[attackType] || attackType || "Событие безопасности";

    const normalizeMonitorAttackType = (attackType) => String(attackType || "").trim();

    const getSeverityKey = (value) => {
        const normalized = String(value || "unknown").toLowerCase();
        return ["critical", "high", "medium", "low"].includes(normalized) ? normalized : "unknown";
    };

    const formatThreatLabel = (value) => severityLabels[getSeverityKey(value)] || value || "Неизвестно";

    const isSuccessful = (attempt) => (
        attempt?.success === true
        || attempt?.success === 1
        || attempt?.success === "1"
    );

    const formatLocation = (attempt) => {
        const localizedCountry = countryLabels[attempt?.country] || attempt?.country;
        const parts = [attempt?.city, localizedCountry].filter(Boolean);
        return parts.length > 0 ? parts.join(", ") : "Неизвестно";
    };

    const setSignalChipState = (id, connected) => {
        const element = byId(id);
        if (!element) return;
        element.classList.remove("state-online", "state-offline");
        element.classList.add(connected ? "state-online" : "state-offline");
    };

    const getLatestAttempt = () => liveAttempts[0] || recentAttempts[0] || null;

    const updateSignalBoard = () => {
        const lastAttempt = getLatestAttempt();
        const last10Min = Number(latestStats?.last_10_min ?? 0);
        const highRisk = Number(latestStats?.high_severity ?? 0);
        const blockedCount = Array.isArray(blockedIps) ? blockedIps.length : 0;
        const topIp = latestAnalyticsSummary?.top_attacker_ips?.[0] || null;
        const topUser = latestAnalyticsSummary?.top_targeted_accounts?.[0] || null;

        let headline = "Поток в рабочем диапазоне";
        let lead = "Поток стабилен.";

        if (!isSocketConnected) {
            headline = "Поток не на связи";
            lead = "Ожидаю восстановление канала.";
        } else if (highRisk >= 8 || last10Min >= 18) {
            headline = "Поток под давлением";
            lead = "Нужна проверка источников и целей.";
        } else if (blockedCount >= 3) {
            headline = "Защита уже отвечает";
            lead = "Система уже применяет блокировки.";
        } else if (last10Min === 0) {
            headline = "Тихое окно";
            lead = "Новых событий почти нет.";
        }

        setText("signalHeadline", headline);
        setText("signalLead", lead);
        setText("signalWindowChip", `10 минут: ${last10Min}`);
        setText(
            "signalLastEventChip",
            `Последнее событие: ${lastAttempt ? formatTimeOnly(lastAttempt.attempt_time || lastAttempt.timestamp || lastAttempt.created_at) : "--"}`
        );
        setText("signalSocketChip", `WebSocket: ${isSocketConnected ? "онлайн" : "офлайн"}`);
        setSignalChipState("signalSocketChip", isSocketConnected);

        if (highRisk > 0) {
            setText("signalPressureValue", `${highRisk} high / critical`);
            setText("signalPressureCopy", `Активных блокировок: ${blockedCount}. За 10 минут зафиксировано ${last10Min} событий.`);
        } else {
            setText("signalPressureValue", last10Min > 0 ? "Фон стабилен" : "Нет всплеска");
            setText("signalPressureCopy", `Высокорисковые инциденты не доминируют. Блокировок сейчас: ${blockedCount}.`);
        }

        if (topUser) {
            setText("signalTargetValue", topUser.username || "неизвестно");
            setText(
                "signalTargetCopy",
                `${topUser.failed_events ?? 0} неудачных попыток • источников: ${topUser.source_ips ?? 0}`
            );
        } else {
            setText("signalTargetValue", "Нет фокуса");
            setText("signalTargetCopy", "После накопления выборки здесь появится самая нагруженная учётная запись.");
        }

        if (topIp) {
            const sourceCountry = countryLabels[topIp.country] || topIp.country || "неизвестный сегмент";
            const sourceValue = topIp.ip_address || sourceCountry;
            setText("signalSourceValue", sourceValue);
            setText(
                "signalSourceCopy",
                `${topIp.failed_events ?? 0} неудачных событий • ${sourceCountry}`
            );
        } else {
            setText("signalSourceValue", "География пуста");
            setText("signalSourceCopy", "???????? ???????? ????? ?????? ??????? ???????????.");
        }
    };

    const setChartStateMessage = (message = "") => {
        const element = byId("chartStateMessage");
        if (!element) return;
        element.textContent = message;
        element.style.display = message ? "block" : "none";
    };

    const setContainerMessage = (listId, message, countId = null) => {
        const container = byId(listId);
        if (!container) return;
        container.innerHTML = `<div class="empty-state">${escapeHtml(message)}</div>`;
        if (countId) {
            setText(countId, 0);
        }
    };

    const setConnectionStatus = (connected) => {
        isSocketConnected = connected;
        const statusElement = byId("wsStatus");
        const statusText = connected ? "онлайн" : "офлайн";

        if (statusElement) {
            if (connected) {
                statusElement.textContent = "Поток онлайн";
                statusElement.className = "connection-status connected";
            } else {
                statusElement.textContent = "Поток офлайн";
                statusElement.className = "connection-status disconnected";
            }
        }

        setText("streamStatusValue", statusText);

        if (connected && liveAttempts.length === 0) {
            renderLiveAttempts(false, "Ожидание новых событий...");
        }

        if (!connected && liveAttempts.length === 0) {
            renderLiveAttempts(false, "Поток событий временно недоступен. Ожидаю восстановление WebSocket.");
        }

        updateSignalBoard();
    };

    const showError = (message) => {
        const errorContainer = byId("errorContainer");
        if (!errorContainer) return;

        errorContainer.innerHTML = `
            <div class="error-message">
                <strong>Ошибка:</strong> ${escapeHtml(message)}
                <br>
                <button class="retry-button" onclick="retryConnection()">Переподключиться</button>
            </div>
        `;
    };

    const clearError = () => {
        const errorContainer = byId("errorContainer");
        if (errorContainer) {
            errorContainer.innerHTML = "";
        }
    };

    const updateLastUpdateTime = () => {
        const lastUpdate = byId("lastUpdate");
        if (lastUpdate) {
            lastUpdate.textContent = `Последнее обновление: ${new Date().toLocaleTimeString("ru-RU", displayTimeOptions)}`;
        }
    };

    const updateStats = (stats) => {
        if (!stats) return;
        latestStats = stats;
        if (typeof stats.total_attempts === "number") {
            recentAttemptsTotal = stats.total_attempts;
        }
        setText("totalAttempts", stats.total_attempts ?? 0);
        setText("successfulAttempts", stats.successful ?? 0);
        setText("failedAttempts", stats.failed ?? 0);
        setText("uniqueUsers", stats.unique_users ?? 0);
        setText("uniqueIPs", stats.unique_ips ?? 0);
        setText("highSeverityEvents", stats.high_severity ?? 0);
        setText("logSources", stats.log_sources ?? 0);
        setText("lastHourAttempts", stats.last_hour ?? 0);
        setText("last10MinAttempts", stats.last_10_min ?? 0);
        updateSignalBoard();
    };

    const buildAttemptField = (label, value, { mono = false } = {}) => {
        if (value === null || value === undefined || value === "") {
            return "";
        }

        return `
            <div class="attempt-field">
                <span class="field-label">${escapeHtml(label)}</span>
                <span class="field-value${mono ? " mono" : ""}">${escapeHtml(value)}</span>
            </div>
        `;
    };

    const buildRawBlock = (label, value) => {
        if (!value) {
            return "";
        }

        return `
            <div class="attempt-raw-block">
                <span class="attempt-raw-label">${escapeHtml(label)}</span>
                <pre class="attempt-raw-content">${escapeHtml(value)}</pre>
            </div>
        `;
    };

    const createAttemptElement = (attempt, options = {}) => {
        const compact = options.compact === true;
        const attemptElement = document.createElement("div");
        const successful = isSuccessful(attempt);
        const severityKey = getSeverityKey(attempt.threat_level);
        const severityLabel = formatThreatLabel(attempt.threat_level);
        const attackTypeLabel = formatAttackTypeLabel(normalizeMonitorAttackType(attempt.attack_type));
        const timestampValue = attempt.attempt_time || attempt.timestamp || attempt.created_at || new Date().toISOString();
        const metadataObject = safeParseJson(attempt.metadata);
        const metadataText = metadataObject ? JSON.stringify(metadataObject, null, 2) : null;
        const locationText = formatLocation(attempt);
        const sourceSummary = [
            formatLogSource(attempt.log_source),
            attempt.source_host,
            attempt.service_name,
            attempt.event_id ? `событие ${attempt.event_id}` : null
        ].filter(Boolean).join(" · ");

        const overviewGrid = [
            buildAttemptField("Пользователь", attempt.username || "неизвестно"),
            buildAttemptField("IP-адрес", attempt.ip_address || "---", { mono: true }),
            buildAttemptField("Локация", locationText),
            buildAttemptField("Клиент", formatClientType(attempt.client_type)),
            buildAttemptField("Источник", sourceSummary || formatLogSource(attempt.log_source)),
            buildAttemptField("Категория", attempt.event_category || "authentication"),
        ].filter(Boolean).join("");

        const compactOverviewGrid = [
            buildAttemptField("Пользователь", attempt.username || "неизвестно"),
            buildAttemptField("IP-адрес", attempt.ip_address || "---", { mono: true }),
            buildAttemptField("Локация", locationText),
            buildAttemptField("Источник", sourceSummary || formatLogSource(attempt.log_source)),
        ].filter(Boolean).join("");

        const detailGrid = [
            buildAttemptField("Узел-источник", attempt.source_host),
            buildAttemptField("Сервис", attempt.service_name),
            buildAttemptField("ID события", attempt.event_id, { mono: true }),
            buildAttemptField("User-Agent", attempt.user_agent),
        ].filter(Boolean).join("");

        const rawBlocks = [
            buildRawBlock("Исходная строка журнала", attempt.raw_message),
            buildRawBlock("Metadata JSON", metadataText),
        ].filter(Boolean).join("");

        const detailsSection = detailGrid || rawBlocks
            ? `
                <details class="attempt-details">
                    <summary>Подробности события</summary>
                    <div class="attempt-details-body">
                        ${detailGrid ? `<div class="attempt-grid">${detailGrid}</div>` : ""}
                        ${rawBlocks}
                    </div>
                </details>
            `
            : "";

        const statusLabel = successful ? "Успешное событие" : "Инцидент безопасности";
        const statusSubtitle = [
            formatClientType(attempt.client_type),
            formatLogSource(attempt.log_source),
        ].filter(Boolean).join(" · ");

        attemptElement.className = `attempt-item ${successful ? "success" : "failed"} severity-${severityKey}${compact ? " compact" : ""}`;
        attemptElement.innerHTML = `
            <div class="attempt-topline">
                <div class="attempt-top-meta">
                    <div class="attempt-status">
                        <span class="attempt-dot"></span>
                        <div class="attempt-status-text">
                            <div class="attempt-status-label">${escapeHtml(statusLabel)}</div>
                            <div class="attempt-status-subtitle">${escapeHtml(statusSubtitle)}</div>
                        </div>
                    </div>
                    <div class="attempt-badges">
                        <span class="attempt-chip attack">${escapeHtml(attackTypeLabel)}</span>
                        <span class="attempt-chip severity-${escapeHtml(severityKey)}">${escapeHtml(severityLabel)}</span>
                        ${attempt.event_id ? `<span class="attempt-chip">${escapeHtml(`ID ${attempt.event_id}`)}</span>` : ""}
                    </div>
                </div>
                <div class="attempt-time">${escapeHtml(formatDateTime(timestampValue))}</div>
            </div>
            <div class="attempt-grid">
                ${compact ? compactOverviewGrid : overviewGrid}
            </div>
            <div class="attempt-reason">
                <span class="attempt-reason-label">Причина / описание</span>
                <span class="attempt-reason-text">${escapeHtml(attempt.reason || "Причина не указана")}</span>
            </div>
            ${detailsSection}
        `;

        return attemptElement;
    };

    const renderAttemptsList = (attempts, listId, countId, options = {}) => {
        const container = byId(listId);
        if (!container) return;

        container.innerHTML = "";
        const items = Array.isArray(attempts) ? attempts : [];
        if (items.length === 0) {
            container.innerHTML = `<div class="empty-state">${escapeHtml(options.emptyText || "Нет данных")}</div>`;
        } else {
            items.forEach((attempt) => {
                container.appendChild(createAttemptElement(attempt, options));
            });
        }

        if (countId) {
            setText(countId, options.totalCount ?? items.length);
        }
    };

    const updateRecentAttemptsPagination = () => {
        const totalItems = Number(recentAttemptsTotal || 0);
        const totalPages = Math.max(1, Math.ceil(totalItems / recentAttemptsPageSize));
        const info = byId("recentAttemptsPageInfo");
        const prevButton = byId("recentAttemptsPrev");
        const nextButton = byId("recentAttemptsNext");

        if (recentAttemptsPage > totalPages) {
            recentAttemptsPage = totalPages;
        }

        if (recentAttemptsPage < 1) {
            recentAttemptsPage = 1;
        }

        if (info) {
            if (totalItems === 0) {
                info.textContent = getRecentAttemptsEmptyText();
            } else {
                const start = ((recentAttemptsPage - 1) * recentAttemptsPageSize) + 1;
                const end = Math.min(recentAttemptsPage * recentAttemptsPageSize, totalItems);
                info.textContent = `Страница ${recentAttemptsPage} из ${totalPages} • показаны ${start}-${end} из ${totalItems}`;
            }
        }

        if (prevButton) {
            prevButton.disabled = totalItems === 0 || recentAttemptsPage <= 1;
        }

        if (nextButton) {
            nextButton.disabled = totalItems === 0 || recentAttemptsPage >= totalPages;
        }
    };

    const setRecentAttemptsUnavailable = (message) => {
        recentAttemptsTotal = 0;
        renderAttemptsList([], "recentAttemptsList", "recentAttemptsCount", {
            compact: true,
            totalCount: 0,
            emptyText: message
        });

        const info = byId("recentAttemptsPageInfo");
        const prevButton = byId("recentAttemptsPrev");
        const nextButton = byId("recentAttemptsNext");

        if (info) {
            info.textContent = message;
        }
        if (prevButton) {
            prevButton.disabled = true;
        }
        if (nextButton) {
            nextButton.disabled = true;
        }
    };

    const renderRecentAttempts = (resetScroll = false) => {
        const items = Array.isArray(recentAttempts) ? recentAttempts : [];
        const totalPages = Math.max(1, Math.ceil(Number(recentAttemptsTotal || 0) / recentAttemptsPageSize));

        if (recentAttemptsPage > totalPages) {
            recentAttemptsPage = totalPages;
        }

        if (recentAttemptsPage < 1) {
            recentAttemptsPage = 1;
        }

        renderAttemptsList(items, "recentAttemptsList", "recentAttemptsCount", {
            compact: true,
            totalCount: Number(recentAttemptsTotal || 0),
            emptyText: getRecentAttemptsEmptyText()
        });
        updateRecentAttemptsPagination();
        updateAttemptFiltersSummary();

        const container = byId("recentAttemptsList");
        if (resetScroll && container) {
            container.scrollTo({ top: 0, behavior: "smooth" });
        }
    };

    const bindRecentAttemptsPagination = () => {
        const prevButton = byId("recentAttemptsPrev");
        const nextButton = byId("recentAttemptsNext");

        if (prevButton) {
            prevButton.addEventListener("click", () => {
                if (recentAttemptsPage <= 1) {
                    return;
                }

                recentAttemptsPage -= 1;
                loadRecentAttempts(true);
            });
        }

        if (nextButton) {
            nextButton.addEventListener("click", () => {
                const totalPages = Math.max(1, Math.ceil(Number(recentAttemptsTotal || 0) / recentAttemptsPageSize));
                if (recentAttemptsPage >= totalPages) {
                    return;
                }

                recentAttemptsPage += 1;
                loadRecentAttempts(true);
            });
        }
    };

    const applyAttemptFilters = (resetScroll = true) => {
        attemptFilters = readAttemptFiltersFromUi();
        recentAttemptsPage = 1;
        updateAttemptFiltersSummary();
        loadRecentAttempts(resetScroll);
    };

    const resetAttemptFilters = () => {
        attemptFilters = { ...defaultAttemptFilters };
        writeAttemptFiltersToUi();
        recentAttemptsPage = 1;
        updateAttemptFiltersSummary();
        loadRecentAttempts(true);
    };

    const bindAttemptFilters = () => {
        const applyButton = byId("attemptFiltersApply");
        const resetButton = byId("attemptFiltersReset");
        const fields = [
            byId("filterUsername"),
            byId("filterIpAddress"),
            byId("filterAttackType"),
            byId("filterThreatLevel"),
            byId("filterMinutes")
        ].filter(Boolean);

        if (applyButton) {
            applyButton.addEventListener("click", () => applyAttemptFilters(true));
        }

        if (resetButton) {
            resetButton.addEventListener("click", () => resetAttemptFilters());
        }

        fields.forEach((field) => {
            field.addEventListener("keydown", (event) => {
                if (event.key === "Enter") {
                    event.preventDefault();
                    applyAttemptFilters(true);
                }
            });
        });
    };

    const renderBlockedIps = (ips, emptyText = "Активных блокировок нет") => {
        const container = byId("blockedIpsList");
        if (!container) return;

        container.innerHTML = "";
        const items = normalizeBlockedIps(ips);
        const totalPages = Math.max(1, Math.ceil(items.length / blockedIpsPageSize));

        if (blockedIpsPage > totalPages) {
            blockedIpsPage = totalPages;
        }

        if (blockedIpsPage < 1) {
            blockedIpsPage = 1;
        }

        const startIndex = (blockedIpsPage - 1) * blockedIpsPageSize;
        const pageItems = items.slice(startIndex, startIndex + blockedIpsPageSize);

        if (pageItems.length === 0) {
            container.innerHTML = `<div class="empty-state">${escapeHtml(emptyText)}</div>`;
        } else {
            pageItems.forEach((item) => {
                const blockedUntilText = item.blocked_until ? formatDateTime(item.blocked_until) : "бессрочно";
                const blockTypeText = item.is_permanent ? "Постоянная блокировка" : "Временная блокировка";
                const element = document.createElement("div");
                element.className = "attempt-item failed severity-high";
                element.innerHTML = `
                    <div class="attempt-topline">
                        <div class="attempt-top-meta">
                            <div class="attempt-status">
                                <span class="attempt-dot"></span>
                                <div class="attempt-status-text">
                                    <div class="attempt-status-label">${escapeHtml(blockTypeText)}</div>
                                    <div class="attempt-status-subtitle">система автоматической защиты</div>
                                </div>
                            </div>
                            <div class="attempt-badges">
                                <span class="attempt-chip severity-high">Блокировка</span>
                            </div>
                        </div>
                        <div class="attempt-time">${escapeHtml(blockedUntilText)}</div>
                    </div>
                    <div class="attempt-grid">
                        ${buildAttemptField("IP-адрес", item.ip_address || "---", { mono: true })}
                        ${buildAttemptField("Действует до", blockedUntilText)}
                    </div>
                    <div class="attempt-reason">
                        <span class="attempt-reason-label">Причина блокировки</span>
                        ${escapeHtml(item.reason || "Причина не указана")}
                    </div>
                `;
                container.appendChild(element);
            });
        }

        setText("blockedIpsCount", items.length);
        setText("blockedIpsPrimary", items.length);
        updateBlockedIpsPagination(emptyText);
        updateSignalBoard();
    };

    const updateLiveAttemptsPagination = (emptyText = "Ожидание новых событий...") => {
        const totalItems = Array.isArray(liveAttempts) ? liveAttempts.length : 0;
        const totalPages = Math.max(1, Math.ceil(totalItems / liveAttemptsPageSize));
        const info = byId("liveAttemptsPageInfo");
        const prevButton = byId("liveAttemptsPrev");
        const nextButton = byId("liveAttemptsNext");

        if (liveAttemptsPage > totalPages) {
            liveAttemptsPage = totalPages;
        }

        if (liveAttemptsPage < 1) {
            liveAttemptsPage = 1;
        }

        if (info) {
            if (totalItems === 0) {
                info.textContent = emptyText;
            } else {
                const start = ((liveAttemptsPage - 1) * liveAttemptsPageSize) + 1;
                const end = Math.min(liveAttemptsPage * liveAttemptsPageSize, totalItems);
                info.textContent = `Страница ${liveAttemptsPage} из ${totalPages} • показаны ${start}-${end} из ${totalItems}`;
            }
        }

        if (prevButton) {
            prevButton.disabled = totalItems === 0 || liveAttemptsPage <= 1;
        }

        if (nextButton) {
            nextButton.disabled = totalItems === 0 || liveAttemptsPage >= totalPages;
        }
    };

    const renderLiveAttempts = (resetScroll = false, emptyText = "Ожидание новых событий...") => {
        const items = Array.isArray(liveAttempts) ? liveAttempts : [];
        const totalPages = Math.max(1, Math.ceil(items.length / liveAttemptsPageSize));

        if (liveAttemptsPage > totalPages) {
            liveAttemptsPage = totalPages;
        }

        if (liveAttemptsPage < 1) {
            liveAttemptsPage = 1;
        }

        const startIndex = (liveAttemptsPage - 1) * liveAttemptsPageSize;
        const pageItems = items.slice(startIndex, startIndex + liveAttemptsPageSize);

        renderAttemptsList(pageItems, "liveAttemptsList", "liveAttemptsCount", {
            totalCount: items.length,
            emptyText
        });
        updateLiveAttemptsPagination(emptyText);

        const container = byId("liveAttemptsList");
        if (resetScroll && container) {
            container.scrollTo({ top: 0, behavior: "smooth" });
        }
    };

    const bindLiveAttemptsPagination = () => {
        const prevButton = byId("liveAttemptsPrev");
        const nextButton = byId("liveAttemptsNext");

        if (prevButton) {
            prevButton.addEventListener("click", () => {
                if (liveAttemptsPage <= 1) {
                    return;
                }

                liveAttemptsPage -= 1;
                renderLiveAttempts(true);
            });
        }

        if (nextButton) {
            nextButton.addEventListener("click", () => {
                const totalPages = Math.max(1, Math.ceil(liveAttempts.length / liveAttemptsPageSize));
                if (liveAttemptsPage >= totalPages) {
                    return;
                }

                liveAttemptsPage += 1;
                renderLiveAttempts(true);
            });
        }
    };

    const updateBlockedIpsPagination = (emptyText = "Активных блокировок нет") => {
        const totalItems = Array.isArray(blockedIps) ? blockedIps.length : 0;
        const totalPages = Math.max(1, Math.ceil(totalItems / blockedIpsPageSize));
        const info = byId("blockedIpsPageInfo");
        const prevButton = byId("blockedIpsPrev");
        const nextButton = byId("blockedIpsNext");

        if (blockedIpsPage > totalPages) {
            blockedIpsPage = totalPages;
        }

        if (blockedIpsPage < 1) {
            blockedIpsPage = 1;
        }

        if (info) {
            if (totalItems === 0) {
                info.textContent = emptyText;
            } else {
                const start = ((blockedIpsPage - 1) * blockedIpsPageSize) + 1;
                const end = Math.min(blockedIpsPage * blockedIpsPageSize, totalItems);
                info.textContent = `Страница ${blockedIpsPage} из ${totalPages} • показаны ${start}-${end} из ${totalItems}`;
            }
        }

        if (prevButton) {
            prevButton.disabled = totalItems === 0 || blockedIpsPage <= 1;
        }

        if (nextButton) {
            nextButton.disabled = totalItems === 0 || blockedIpsPage >= totalPages;
        }
    };

    const bindBlockedIpsPagination = () => {
        const prevButton = byId("blockedIpsPrev");
        const nextButton = byId("blockedIpsNext");

        if (prevButton) {
            prevButton.addEventListener("click", () => {
                if (blockedIpsPage <= 1) {
                    return;
                }

                blockedIpsPage -= 1;
                renderBlockedIps(blockedIps);

                const container = byId("blockedIpsList");
                if (container) {
                    container.scrollTo({ top: 0, behavior: "smooth" });
                }
            });
        }

        if (nextButton) {
            nextButton.addEventListener("click", () => {
                const totalPages = Math.max(1, Math.ceil(blockedIps.length / blockedIpsPageSize));
                if (blockedIpsPage >= totalPages) {
                    return;
                }

                blockedIpsPage += 1;
                renderBlockedIps(blockedIps);

                const container = byId("blockedIpsList");
                if (container) {
                    container.scrollTo({ top: 0, behavior: "smooth" });
                }
            });
        }
    };

    const renderAnalyticsList = (listId, countId, items, renderItem, emptyText = "Нет данных") => {
        const container = byId(listId);
        if (!container) return;

        const normalizedItems = Array.isArray(items) ? items : [];
        container.innerHTML = "";

        if (normalizedItems.length === 0) {
            container.innerHTML = `<div class="empty-state">${escapeHtml(emptyText)}</div>`;
        } else {
            normalizedItems.forEach((item) => {
                const element = document.createElement("div");
                element.className = "analytics-item";
                element.innerHTML = renderItem(item);
                container.appendChild(element);
            });
        }

        if (countId) {
            setText(countId, normalizedItems.length);
        }
    };

    const updateAnalyticsSummary = (summary) => {
        if (!summary) return;
        latestAnalyticsSummary = summary;

        renderAnalyticsList(
            "analyticsLogSources",
            "analyticsLogSourceCount",
            summary.log_sources,
            (item) => `
                <div class="analytics-main">
                    <div class="analytics-title">${escapeHtml(formatLogSource(item.source))}</div>
                    <div class="analytics-value">${escapeHtml(item.count ?? 0)}</div>
                </div>
                <div class="analytics-meta">Количество событий из этого источника</div>
            `,
            "Источников журналов пока нет"
        );

        renderAnalyticsList(
            "analyticsSeverity",
            "analyticsSeverityCount",
            summary.severity_breakdown,
            (item) => `
                <div class="analytics-main">
                    <div class="analytics-title">${escapeHtml(formatThreatLabel(item.key))}</div>
                    <div class="analytics-value">${escapeHtml(item.count ?? 0)}</div>
                </div>
                <div class="analytics-meta">Количество событий с этим уровнем критичности</div>
            `,
            "Данных о критичности пока нет"
        );

        renderAnalyticsList(
            "analyticsTopIps",
            "analyticsIpsCount",
            summary.top_attacker_ips,
            (item) => `
                <div class="analytics-main">
                    <div class="analytics-title">${escapeHtml(item.ip_address || "---")}</div>
                    <div class="analytics-value">${escapeHtml(item.failed_events ?? 0)} неудачных</div>
                </div>
                <div class="analytics-meta">
                    ${escapeHtml([item.city, countryLabels[item.country] || item.country].filter(Boolean).join(", ") || "Неизвестная локация")}
                    | целей: ${escapeHtml(item.targeted_accounts ?? 0)}
                    | высокий риск: ${escapeHtml(item.high_severity_events ?? 0)}
                    | последнее событие: ${escapeHtml(formatDateTime(item.last_seen))}
                </div>
            `,
            "Активность атакующих IP пока не зафиксирована"
        );

        renderAnalyticsList(
            "analyticsTopUsers",
            "analyticsUsersCount",
            summary.top_targeted_accounts,
            (item) => `
                <div class="analytics-main">
                    <div class="analytics-title">${escapeHtml(item.username || "неизвестно")}</div>
                    <div class="analytics-value">${escapeHtml(item.failed_events ?? 0)} неудачных</div>
                </div>
                <div class="analytics-meta">
                    всего: ${escapeHtml(item.total_events ?? 0)}
                    | успешных: ${escapeHtml(item.successful_events ?? 0)}
                    | IP-источников: ${escapeHtml(item.source_ips ?? 0)}
                    | последнее событие: ${escapeHtml(formatDateTime(item.last_seen))}
                </div>
            `,
            "Целевые учетные записи пока не зафиксированы"
        );

        updateSignalBoard();
    };

    const setAnalyticsUnavailable = (message) => {
        latestAnalyticsSummary = null;
        renderAnalyticsList("analyticsLogSources", "analyticsLogSourceCount", [], () => "", message);
        renderAnalyticsList("analyticsSeverity", "analyticsSeverityCount", [], () => "", message);
        renderAnalyticsList("analyticsTopIps", "analyticsIpsCount", [], () => "", message);
        renderAnalyticsList("analyticsTopUsers", "analyticsUsersCount", [], () => "", message);
        updateSignalBoard();
    };

    const fetchJson = async (path) => {
        const response = await fetch(`${apiBase}${path}`);
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}`);
        }
        return response.json();
    };

    const loadStats = async () => {
        try {
            const data = await fetchJson(`/api/stats?event_category=${encodeURIComponent(monitorEventCategory)}`);
            if (data.success) {
                updateStats(data.data);
                updateLastUpdateTime();
            }
        } catch (error) {
            console.error("Ошибка загрузки статистики:", error);
            setText("streamStatusValue", "нет данных");
        }
    };

    const loadRecentAttempts = async (resetScroll = false) => {
        try {
            const offset = Math.max(0, (recentAttemptsPage - 1) * recentAttemptsPageSize);
            const data = await fetchJson(buildAttemptsQuery(recentAttemptsPageSize, offset));
            if (data.success) {
                recentAttempts = normalizeAttempts(
                    Array.isArray(data.data) ? data.data : [],
                    recentAttemptsPageSize
                );
                recentAttemptsTotal = Number(data.total_count ?? data.count ?? recentAttempts.length);
                renderRecentAttempts(resetScroll);
                updateSignalBoard();
            }
        } catch (error) {
            console.error("Ошибка загрузки событий:", error);
            recentAttempts = [];
            setRecentAttemptsUnavailable("История событий временно недоступна. Ожидаю следующий цикл обновления.");
            updateSignalBoard();
        }
    };

    const loadBlockedIps = async () => {
        try {
            const data = await fetchJson("/api/blocked-ips");
            if (data.success) {
                blockedIps = normalizeBlockedIps(data.data || []);
                renderBlockedIps(blockedIps);
            }
        } catch (error) {
            console.error("Ошибка загрузки блокировок:", error);
            blockedIps = normalizeBlockedIps(blockedIps);
            renderBlockedIps(
                blockedIps,
                blockedIps.length > 0
                    ? "Активные блокировки сохранены локально до истечения времени."
                    : "Статус блокировок временно недоступен."
            );
        }
    };

    const loadAnalyticsSummary = async () => {
        try {
            const data = await fetchJson(`/api/analytics/summary?event_category=${encodeURIComponent(monitorEventCategory)}`);
            if (data.success) {
                updateAnalyticsSummary(data.data);
            }
        } catch (error) {
            console.error("Ошибка загрузки аналитической сводки:", error);
            setAnalyticsUnavailable("Аналитическая сводка временно недоступна.");
        }
    };

    const initChart = () => {
        const canvas = byId("totalChart");
        if (!canvas || !window.Chart) return;

        totalChart = new Chart(canvas, {
            type: "doughnut",
            data: {
                labels: ["Успешные входы", "Ошибки авторизации"],
                datasets: [{
                    data: [0, 0],
                    backgroundColor: ["#22c55e", "#ef4444"],
                    borderWidth: 0
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        labels: {
                            color: "#e5eefb"
                        }
                    }
                }
            }
        });
    };

    const updateChartValues = (chartData) => {
        const total = chartData?.total || {};
        const successful = total.successful ?? 0;
        const failed = total.failed ?? 0;
        const totalCount = total.total ?? (successful + failed);
        const attackTypes = Array.isArray(chartData?.attack_types)
            ? chartData.attack_types.filter((item) => Number(item.count) > 0)
            : [];
        const mergedAttackTypes = (() => {
            const groups = new Map();

            attackTypes.forEach((item) => {
                const normalizedKey = normalizeMonitorAttackType(item?.key);
                if (!normalizedKey) {
                    return;
                }

                const current = groups.get(normalizedKey) || {
                    key: normalizedKey,
                    label: formatAttackTypeLabel(normalizedKey),
                    count: 0
                };

                current.count += Number(item?.count ?? 0);
                groups.set(normalizedKey, current);
            });

            return [...groups.values()];
        })();

        setText("chartSuccessful", successful);
        setText("chartFailed", failed);
        setText("chartTotal", totalCount);

        if (!totalChart) return;

        if (mergedAttackTypes.length > 0) {
            totalChart.data.labels = mergedAttackTypes.map((item) => item.label);
            totalChart.data.datasets[0].data = mergedAttackTypes.map((item) => item.count);
            totalChart.data.datasets[0].backgroundColor = mergedAttackTypes.map(
                (item) => attackTypeColors[item.key] || "#38bdf8"
            );
        } else {
            totalChart.data.labels = ["Успешные входы", "Ошибки авторизации"];
            totalChart.data.datasets[0].data = [successful, failed];
            totalChart.data.datasets[0].backgroundColor = ["#22c55e", "#ef4444"];
        }

        totalChart.update();
    };

    const loadChartData = async () => {
        try {
            const data = await fetchJson(`/api/chart_data?event_category=${encodeURIComponent(monitorEventCategory)}`);
            if (data.success) {
                updateChartValues(data.data);
                const hasAttackTypes = Array.isArray(data.data?.attack_types) && data.data.attack_types.some((item) => Number(item.count) > 0);
                const totalCount = Number(data.data?.total?.total ?? 0);
                setChartStateMessage(hasAttackTypes || totalCount > 0 ? "" : "Для диаграммы пока не накопилось данных.");
            }
        } catch (error) {
            console.error("Ошибка загрузки диаграммы:", error);
            setChartStateMessage("Диаграмма временно недоступна. Ожидаю следующий цикл обновления.");
        }
    };

    const pushRealtimeEvent = (attempt) => {
        const attemptKey = getAttemptKey(attempt);
        const liveHasAttempt = liveAttempts.some((item) => getAttemptKey(item) === attemptKey);

        if (!liveHasAttempt) {
            liveAttempts = normalizeAttempts([attempt, ...liveAttempts], maxLiveAttempts);
        }

        if (!liveHasAttempt) {
            renderLiveAttempts();
            updateSignalBoard();
            return true;
        }

        return false;
    };

    const handleWebSocketMessage = (message) => {
        if (!message || !message.type) return;

        if (message.type === "init") {
            // Hydrate the archive from the paged REST API so the first render
            // uses the real total counter and the correct page size.
            loadRecentAttempts();
            renderLiveAttempts(false, isSocketConnected ? "Ожидание новых событий..." : "Подключение к потоку...");
            loadStats();
            loadChartData();
            loadAnalyticsSummary();
            loadBlockedIps();
            updateSignalBoard();
            updateLastUpdateTime();
            return;
        }

        if ((message.type === "login_attempt" || message.type === "security_event") && message.data) {
            if (!isAuthenticationAttempt(message.data)) {
                return;
            }

            const changed = pushRealtimeEvent(message.data);
            if (changed) {
                loadRecentAttempts();
                loadStats();
                loadChartData();
                loadAnalyticsSummary();
            }
            return;
        }

        if (message.type === "ip_blocked") {
            if (message.data) {
                mergeBlockedIp(message.data);
                renderBlockedIps(blockedIps);
            }
            loadBlockedIps();
            return;
        }

        if (message.type === "stats_update") {
            loadStats();
            loadChartData();
            loadAnalyticsSummary();
            updateLastUpdateTime();
        }
    };

    const connectWebSocket = () => {
        if (ws) {
            ws.close();
        }

        ws = new WebSocket(wsUrl);
        ws.onopen = () => {
            setConnectionStatus(true);
            clearError();
            console.log("WebSocket подключен");
        };
        ws.onmessage = (event) => {
            try {
                handleWebSocketMessage(JSON.parse(event.data));
            } catch (error) {
                console.error("Ошибка парсинга WebSocket:", error);
            }
        };
        ws.onerror = (error) => {
            console.error("Ошибка WebSocket:", error);
            setConnectionStatus(false);
        };
        ws.onclose = () => {
            setConnectionStatus(false);
            if (reconnectTimer) {
                clearTimeout(reconnectTimer);
            }
            reconnectTimer = setTimeout(connectWebSocket, 5000);
        };
    };

    const loadInitialData = () => {
        loadStats();
        loadRecentAttempts();
        loadBlockedIps();
        loadChartData();
        loadAnalyticsSummary();
    };

    window.retryConnection = () => {
        clearError();
        connectWebSocket();
        loadInitialData();
    };

    window.addEventListener("load", () => {
        writeAttemptFiltersToUi();
        updateAttemptFiltersSummary();
        bindAttemptFilters();
        bindRecentAttemptsPagination();
        bindLiveAttemptsPagination();
        bindBlockedIpsPagination();
        initChart();
        renderLiveAttempts(false, "Подключение к потоку...");
        renderBlockedIps([], "Активных блокировок нет");
        loadInitialData();
        connectWebSocket();
        statsRefreshTimer = setInterval(loadStats, 10000);
        attemptsRefreshTimer = setInterval(loadRecentAttempts, 15000);
        blockedRefreshTimer = setInterval(loadBlockedIps, 30000);
        chartRefreshTimer = setInterval(loadChartData, 15000);
        analyticsRefreshTimer = setInterval(loadAnalyticsSummary, 15000);
    });
})();
