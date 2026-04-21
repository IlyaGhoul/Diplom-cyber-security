(() => {
    const apiBase = typeof window.CYBER_VIS_API_BASE !== "undefined"
        ? window.CYBER_VIS_API_BASE.replace(/\/$/, "")
        : `${location.protocol}//${location.host}`;
    const wsUrl = typeof window.CYBER_VIS_WS_URL !== "undefined"
        ? window.CYBER_VIS_WS_URL
        : (location.protocol === "https:"
            ? `wss://${location.host}/ws/monitor`
            : `ws://${location.host}/ws/monitor`);

    let ws = null;
    let totalChart = null;
    let reconnectTimer = null;
    let chartRefreshTimer = null;
    let statsRefreshTimer = null;
    let attemptsRefreshTimer = null;
    let blockedRefreshTimer = null;
    let mapRefreshTimer = null;
    let analyticsRefreshTimer = null;
    let attackMap = null;
    let attackMarkersLayer = null;

    let liveAttempts = [];
    let recentAttempts = [];
    let blockedIps = [];
    let attackMapAttempts = [];
    let recentAttemptsPage = 1;

    const maxLiveAttempts = 20;
    const maxRecentAttempts = 20;
    const recentAttemptsPageSize = 5;

    const countryCoordinates = {
        Netherlands: [52.1326, 5.2913],
        "The Netherlands": [52.1326, 5.2913],
        Russia: [61.524, 105.3188],
        "Russian Federation": [61.524, 105.3188],
        "United States": [37.0902, -95.7129],
        "United States of America": [37.0902, -95.7129],
        Germany: [51.1657, 10.4515],
        France: [46.2276, 2.2137],
        "United Kingdom": [55.3781, -3.436],
        Poland: [51.9194, 19.1451],
        Finland: [61.9241, 25.7482],
        Sweden: [60.1282, 18.6435],
        China: [35.8617, 104.1954],
        India: [20.5937, 78.9629],
        Brazil: [-14.235, -51.9253],
        Canada: [56.1304, -106.3468],
        Japan: [36.2048, 138.2529],
        "South Korea": [35.9078, 127.7669],
        Turkey: [38.9637, 35.2433],
        Ukraine: [48.3794, 31.1656],
        Kazakhstan: [48.0196, 66.9237],
        "Republic of Lithuania": [55.1694, 23.8813]
    };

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
        demo_security: "Демо-журнал безопасности",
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
        suspicious_success: "Подозрительный успешный вход",
        failed_login: "Ошибка авторизации",
        brute_force: "Перебор паролей",
        password_spraying: "Распыление паролей",
        account_enumeration: "Перебор пользователей"
    };

    const attackTypeColors = {
        successful_login: "#22c55e",
        suspicious_success: "#f59e0b",
        failed_login: "#ef4444",
        brute_force: "#f97316",
        password_spraying: "#ec4899",
        account_enumeration: "#8b5cf6"
    };

    const severityLabels = {
        critical: "Критический",
        high: "Высокий",
        medium: "Средний",
        low: "Низкий",
        unknown: "Неизвестно"
    };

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

    const formatDateTime = (value) => {
        if (!value) return "---";
        const parsedDate = new Date(value);
        return Number.isNaN(parsedDate.getTime()) ? String(value) : parsedDate.toLocaleString();
    };

    const formatLogSource = (source) => logSourceLabels[source] || source || "неизвестно";
    const formatClientType = (clientType) => clientTypeLabels[clientType] || clientType || "неизвестно";
    const formatAttackTypeLabel = (attackType) => attackTypeLabels[attackType] || attackType || "Событие безопасности";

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

    const hasExactCoordinates = (attempt) => {
        const latitude = Number(attempt?.latitude);
        const longitude = Number(attempt?.longitude);
        return Number.isFinite(latitude) && Number.isFinite(longitude);
    };

    const resolveCoordinates = (attempt) => {
        if (hasExactCoordinates(attempt)) {
            return {
                latitude: Number(attempt.latitude),
                longitude: Number(attempt.longitude),
                precision: "точные координаты IP"
            };
        }

        const country = String(attempt?.country || "").trim();
        const countryCenter = countryCoordinates[country];
        if (countryCenter) {
            return {
                latitude: countryCenter[0],
                longitude: countryCenter[1],
                precision: "примерно по стране"
            };
        }

        return null;
    };

    const formatLocation = (attempt) => {
        const localizedCountry = countryLabels[attempt?.country] || attempt?.country;
        const parts = [attempt?.city, localizedCountry].filter(Boolean);
        return parts.length > 0 ? parts.join(", ") : "Неизвестно";
    };

    const setMapEmptyState = (
        visible,
        text = "Координаты появятся после поступления событий с публичных IP-адресов."
    ) => {
        const element = byId("mapEmptyState");
        if (!element) return;
        element.textContent = text;
        element.style.display = visible ? "block" : "none";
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
        const statusElement = byId("wsStatus");
        const statusText = connected ? "онлайн" : "офлайн";

        if (statusElement) {
            if (connected) {
                statusElement.textContent = "WebSocket подключен";
                statusElement.className = "connection-status connected";
            } else {
                statusElement.textContent = "WebSocket недоступен";
                statusElement.className = "connection-status disconnected";
            }
        }

        setText("streamStatusValue", statusText);

        if (connected && liveAttempts.length === 0) {
            setContainerMessage("liveAttemptsList", "Ожидание новых событий...", "liveAttemptsCount");
        }

        if (!connected && liveAttempts.length === 0) {
            setContainerMessage(
                "liveAttemptsList",
                "Поток событий временно недоступен. Ожидаю восстановление WebSocket.",
                "liveAttemptsCount"
            );
        }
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
            lastUpdate.textContent = `Последнее обновление: ${new Date().toLocaleTimeString()}`;
        }
    };

    const updateStats = (stats) => {
        if (!stats) return;
        setText("totalAttempts", stats.total_attempts ?? 0);
        setText("successfulAttempts", stats.successful ?? 0);
        setText("failedAttempts", stats.failed ?? 0);
        setText("uniqueUsers", stats.unique_users ?? 0);
        setText("uniqueIPs", stats.unique_ips ?? 0);
        setText("highSeverityEvents", stats.high_severity ?? 0);
        setText("logSources", stats.log_sources ?? 0);
        setText("lastHourAttempts", stats.last_hour ?? 0);
        setText("last10MinAttempts", stats.last_10_min ?? 0);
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
        const attackTypeLabel = formatAttackTypeLabel(attempt.attack_type);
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
        const totalItems = Array.isArray(recentAttempts) ? recentAttempts.length : 0;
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
                info.textContent = "Событий пока нет";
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
        const totalPages = Math.max(1, Math.ceil(items.length / recentAttemptsPageSize));

        if (recentAttemptsPage > totalPages) {
            recentAttemptsPage = totalPages;
        }

        if (recentAttemptsPage < 1) {
            recentAttemptsPage = 1;
        }

        const startIndex = (recentAttemptsPage - 1) * recentAttemptsPageSize;
        const pageItems = items.slice(startIndex, startIndex + recentAttemptsPageSize);

        renderAttemptsList(pageItems, "recentAttemptsList", "recentAttemptsCount", {
            compact: true,
            totalCount: items.length
        });
        updateRecentAttemptsPagination();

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
                renderRecentAttempts(true);
            });
        }

        if (nextButton) {
            nextButton.addEventListener("click", () => {
                const totalPages = Math.max(1, Math.ceil(recentAttempts.length / recentAttemptsPageSize));
                if (recentAttemptsPage >= totalPages) {
                    return;
                }

                recentAttemptsPage += 1;
                renderRecentAttempts(true);
            });
        }
    };

    const renderBlockedIps = (ips, emptyText = "Активных блокировок нет") => {
        const container = byId("blockedIpsList");
        if (!container) return;

        container.innerHTML = "";
        const items = Array.isArray(ips) ? ips : [];

        if (items.length === 0) {
            container.innerHTML = `<div class="empty-state">${escapeHtml(emptyText)}</div>`;
        } else {
            items.forEach((item) => {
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
    };

    const setAnalyticsUnavailable = (message) => {
        renderAnalyticsList("analyticsLogSources", "analyticsLogSourceCount", [], () => "", message);
        renderAnalyticsList("analyticsSeverity", "analyticsSeverityCount", [], () => "", message);
        renderAnalyticsList("analyticsTopIps", "analyticsIpsCount", [], () => "", message);
        renderAnalyticsList("analyticsTopUsers", "analyticsUsersCount", [], () => "", message);
    };

    const initAttackMap = () => {
        const mapElement = byId("attackMap");
        if (!mapElement || !window.L || attackMap) return;

        attackMap = L.map(mapElement, {
            scrollWheelZoom: false,
            worldCopyJump: true
        }).setView([20, 0], 2);

        L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
            maxZoom: 18,
            attribution: "&copy; OpenStreetMap"
        }).addTo(attackMap);

        attackMarkersLayer = L.featureGroup().addTo(attackMap);
        setTimeout(() => attackMap.invalidateSize(), 250);
    };

    const createMapPopup = (attempt) => {
        const status = isSuccessful(attempt) ? "Успешное событие" : "Инцидент безопасности";
        const location = formatLocation(attempt);
        const coordinates = resolveCoordinates(attempt);
        const sourceText = [
            formatLogSource(attempt.log_source),
            attempt.source_host,
            attempt.service_name
        ].filter(Boolean).join(" · ");

        return `
            <strong>${escapeHtml(status)}</strong><br>
            Пользователь: ${escapeHtml(attempt.username || "неизвестно")}<br>
            IP: ${escapeHtml(attempt.ip_address || "---")}<br>
            Локация: ${escapeHtml(location)}<br>
            Точность: ${escapeHtml(coordinates?.precision || "нет координат")}<br>
            Тип атаки: ${escapeHtml(formatAttackTypeLabel(attempt.attack_type))}<br>
            Угроза: ${escapeHtml(formatThreatLabel(attempt.threat_level))}<br>
            ${sourceText ? `Источник: ${escapeHtml(sourceText)}<br>` : ""}
            Время: ${escapeHtml(formatDateTime(attempt.attempt_time || Date.now()))}
        `;
    };

    const addAttemptMarker = (attempt) => {
        initAttackMap();
        const coordinates = resolveCoordinates(attempt);
        if (!attackMap || !attackMarkersLayer || !coordinates) {
            return false;
        }

        const color = isSuccessful(attempt) ? "#22c55e" : "#ef4444";
        const isApproximate = coordinates.precision !== "точные координаты IP";
        const marker = L.circleMarker([coordinates.latitude, coordinates.longitude], {
            radius: isApproximate ? 12 : 9,
            color,
            fillColor: color,
            fillOpacity: isApproximate ? 0.5 : 0.85,
            weight: 2,
            dashArray: isApproximate ? "5 5" : null
        });

        marker.bindPopup(createMapPopup(attempt));
        marker.addTo(attackMarkersLayer);
        return true;
    };

    const renderAttackMap = (attempts) => {
        initAttackMap();
        if (!attackMap || !attackMarkersLayer) {
            setMapEmptyState(true, "Карта не загрузилась. Проверь подключение Leaflet CDN.");
            return;
        }

        attackMarkersLayer.clearLayers();
        const plotted = (Array.isArray(attempts) ? attempts : []).filter(addAttemptMarker);
        setMapEmptyState(plotted.length === 0);

        if (plotted.length > 0) {
            const bounds = attackMarkersLayer.getBounds();
            if (bounds.isValid()) {
                attackMap.fitBounds(bounds.pad(0.25), { maxZoom: 6 });
            }
        }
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
            const data = await fetchJson("/api/stats");
            if (data.success) {
                updateStats(data.data);
                updateLastUpdateTime();
            }
        } catch (error) {
            console.error("Ошибка загрузки статистики:", error);
            setText("streamStatusValue", "нет данных");
        }
    };

    const loadRecentAttempts = async () => {
        try {
            const data = await fetchJson("/api/attempts?limit=20");
            if (data.success) {
                recentAttempts = data.data || [];
                renderRecentAttempts();
            }
        } catch (error) {
            console.error("Ошибка загрузки событий:", error);
            recentAttempts = [];
            setRecentAttemptsUnavailable("История событий временно недоступна. Ожидаю следующий цикл обновления.");
        }
    };

    const loadBlockedIps = async () => {
        try {
            const data = await fetchJson("/api/blocked-ips");
            if (data.success) {
                blockedIps = data.data || [];
                renderBlockedIps(blockedIps);
            }
        } catch (error) {
            console.error("Ошибка загрузки блокировок:", error);
            blockedIps = [];
            renderBlockedIps([], "Статус блокировок временно недоступен.");
        }
    };

    const loadAnalyticsSummary = async () => {
        try {
            const data = await fetchJson("/api/analytics/summary?limit=8");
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

        setText("chartSuccessful", successful);
        setText("chartFailed", failed);
        setText("chartTotal", totalCount);

        if (!totalChart) return;

        if (attackTypes.length > 0) {
            totalChart.data.labels = attackTypes.map((item) => item.label);
            totalChart.data.datasets[0].data = attackTypes.map((item) => item.count);
            totalChart.data.datasets[0].backgroundColor = attackTypes.map(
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
            const data = await fetchJson("/api/chart_data");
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

    const loadAttackMapData = async () => {
        try {
            const data = await fetchJson("/api/attack-map?limit=200");
            if (data.success) {
                attackMapAttempts = data.data || [];
                renderAttackMap(attackMapAttempts);
            }
        } catch (error) {
            console.error("Ошибка загрузки карты:", error);
            setMapEmptyState(true, "Карта временно недоступна. Попробуй обновить данные позже.");
        }
    };

    const pushRealtimeEvent = (attempt) => {
        liveAttempts.unshift(attempt);
        if (liveAttempts.length > maxLiveAttempts) {
            liveAttempts = liveAttempts.slice(0, maxLiveAttempts);
        }

        recentAttempts.unshift(attempt);
        if (recentAttempts.length > maxRecentAttempts) {
            recentAttempts = recentAttempts.slice(0, maxRecentAttempts);
        }

        renderAttemptsList(liveAttempts, "liveAttemptsList", "liveAttemptsCount");
        renderRecentAttempts();

        if (addAttemptMarker(attempt)) {
            attackMapAttempts.unshift(attempt);
            attackMapAttempts = attackMapAttempts.slice(0, 200);
            setMapEmptyState(false);
            const coordinates = resolveCoordinates(attempt);
            if (attackMap && coordinates) {
                attackMap.panTo([coordinates.latitude, coordinates.longitude], { animate: true });
            }
        }
    };

    const handleWebSocketMessage = (message) => {
        if (!message || !message.type) return;

        if (message.type === "init") {
            updateStats(message.data?.stats);
            updateChartValues(message.data?.chart_data);
            updateAnalyticsSummary(message.data?.analytics_summary);
            recentAttempts = message.data?.recent_attempts || [];
            renderRecentAttempts();
            if (recentAttempts.length > 0) {
                renderAttackMap(recentAttempts);
            }
            updateLastUpdateTime();
            return;
        }

        if ((message.type === "login_attempt" || message.type === "security_event") && message.data) {
            pushRealtimeEvent(message.data);
            loadStats();
            loadChartData();
            loadAnalyticsSummary();
            return;
        }

        if (message.type === "ip_blocked") {
            loadBlockedIps();
            return;
        }

        if (message.type === "stats_update") {
            updateStats(message.data);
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
        loadAttackMapData();
    };

    window.retryConnection = () => {
        clearError();
        connectWebSocket();
        loadInitialData();
    };

    window.addEventListener("load", () => {
        bindRecentAttemptsPagination();
        initChart();
        initAttackMap();
        loadInitialData();
        connectWebSocket();
        statsRefreshTimer = setInterval(loadStats, 10000);
        attemptsRefreshTimer = setInterval(loadRecentAttempts, 15000);
        blockedRefreshTimer = setInterval(loadBlockedIps, 30000);
        chartRefreshTimer = setInterval(loadChartData, 15000);
        analyticsRefreshTimer = setInterval(loadAnalyticsSummary, 15000);
        mapRefreshTimer = setInterval(loadAttackMapData, 30000);
    });
})();
