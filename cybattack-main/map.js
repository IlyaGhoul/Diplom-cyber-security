(() => {
    const apiBase = typeof window.CYBER_VIS_API_BASE !== "undefined"
        ? window.CYBER_VIS_API_BASE.replace(/\/$/, "")
        : `${location.protocol}//${location.host}`;
    const wsUrl = typeof window.CYBER_VIS_WS_URL !== "undefined"
        ? window.CYBER_VIS_WS_URL
        : (location.protocol === "https:"
            ? `wss://${location.host}/ws/monitor`
            : `ws://${location.host}/ws/monitor`);

    const MAP_STYLE = {
        version: 8,
        sources: {
            "carto-dark-raster": {
                type: "raster",
                tiles: ["https://basemaps.cartocdn.com/dark_all/{z}/{x}/{y}.png"],
                tileSize: 256,
                minzoom: 0,
                maxzoom: 20,
                attribution: "© OpenStreetMap contributors © CARTO",
            },
        },
        layers: [
            {
                id: "carto-dark-raster-layer",
                type: "raster",
                source: "carto-dark-raster",
            },
        ],
        id: "cyber-vis-map",
    };

    let ws = null;
    let reconnectTimer = null;
    let refreshTimer = null;
    let attackMap = null;
    let mapReady = false;
    let mapMarkers = [];
    let mapAttempts = [];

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
        "Republic of Lithuania": [55.1694, 23.8813],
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
        Unknown: "Неизвестно",
        Local: "Локальное",
    };

    const logSourceLabels = {
        api_login: "API авторизации",
        demo_security: "Демо-журнал безопасности",
        manual_test: "Ручной тест",
        log_ingest: "Импорт журнала",
        windows_security: "Журнал Windows Security",
        linux_auth: "Журнал Linux auth",
    };

    const attackTypeLabels = {
        successful_login: "Успешный вход",
        suspicious_success: "Подозрительный успешный вход",
        failed_login: "Ошибка авторизации",
        brute_force: "Перебор паролей",
        password_spraying: "Распыление паролей",
        account_enumeration: "Перебор пользователей",
    };

    const severityLabels = {
        critical: "Критический",
        high: "Высокий",
        medium: "Средний",
        low: "Низкий",
        unknown: "Неизвестно",
    };

    const byId = (id) => document.getElementById(id);

    const setText = (id, value) => {
        const element = byId(id);
        if (element) {
            element.textContent = value;
        }
    };

    const formatDateTime = (value) => {
        if (!value) {
            return "--";
        }

        const parsedDate = new Date(value);
        return Number.isNaN(parsedDate.getTime())
            ? String(value)
            : parsedDate.toLocaleString("ru-RU");
    };

    const formatTimeOnly = (value) => {
        if (!value) {
            return "--";
        }

        const parsedDate = new Date(value);
        return Number.isNaN(parsedDate.getTime())
            ? String(value)
            : parsedDate.toLocaleTimeString("ru-RU", {
                hour: "2-digit",
                minute: "2-digit",
                second: "2-digit",
            });
    };

    const formatLogSource = (source) => logSourceLabels[source] || source || "неизвестно";
    const formatAttackTypeLabel = (attackType) => attackTypeLabels[attackType] || attackType || "Событие безопасности";
    const formatThreatLabel = (value) => severityLabels[String(value || "unknown").toLowerCase()] || "Неизвестно";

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
                precision: "точные координаты IP",
            };
        }

        const country = String(attempt?.country || "").trim();
        const countryCenter = countryCoordinates[country];
        if (countryCenter) {
            return {
                latitude: countryCenter[0],
                longitude: countryCenter[1],
                precision: "примерно по стране",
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
        if (!element) {
            return;
        }

        element.textContent = text;
        element.style.display = visible ? "block" : "none";
    };

    const updateLastUpdate = () => {
        setText("mapLastUpdate", new Date().toLocaleTimeString("ru-RU"));
    };

    const updateStreamStatus = (connected) => {
        const element = byId("mapWsStatus");
        if (!element) {
            return;
        }

        element.textContent = connected ? "Поток онлайн" : "Поток офлайн";
        element.className = `status-pill ${connected ? "online" : "offline"}`;
    };

    const updateMetrics = (attempts) => {
        const items = Array.isArray(attempts) ? attempts : [];
        const plotted = items.filter((attempt) => resolveCoordinates(attempt));
        const exactCount = plotted.filter(hasExactCoordinates).length;
        const countries = new Set(
            plotted
                .map((attempt) => countryLabels[attempt?.country] || attempt?.country)
                .filter(Boolean)
        );
        const latest = items[0] || null;
        const latestSource = latest
            ? [latest.ip_address, countryLabels[latest.country] || latest.country].filter(Boolean).join(" • ")
            : "Источник появится после первого события";

        setText("mapPlottedValue", plotted.length);
        setText(
            "mapPlottedCopy",
            plotted.length > 0
                ? "Точки с координатами или центрами стран."
                : "Пока нет точек для отображения."
        );
        setText("mapExactValue", exactCount);
        setText(
            "mapExactCopy",
            exactCount > 0
                ? "События с точной геопозицией IP."
                : "Сейчас видны только приблизительные привязки."
        );
        setText("mapCountriesValue", countries.size);
        setText(
            "mapCountriesCopy",
            countries.size > 0
                ? `${Array.from(countries).slice(0, 3).join(", ")}${countries.size > 3 ? "..." : ""}`
                : "География заполнится после новых событий."
        );
        setText(
            "mapLatestValue",
            latest ? formatTimeOnly(latest.attempt_time || latest.timestamp || latest.created_at) : "--"
        );
        setText("mapLatestCopy", latestSource);
    };

    const createMarkerElement = (attempt, exact) => {
        const element = document.createElement("div");
        element.className = `map-attack-marker ${isSuccessful(attempt) ? "success" : "failed"} ${exact ? "exact" : "approx"}`;
        element.setAttribute("aria-hidden", "true");
        return element;
    };

    const createMapPopupHtml = (attempt) => {
        const coordinates = resolveCoordinates(attempt);
        const sourceText = [
            formatLogSource(attempt.log_source),
            attempt.source_host,
            attempt.service_name,
        ].filter(Boolean).join(" • ");

        return `
            <div class="attack-map-popup">
                <strong>${isSuccessful(attempt) ? "Успешное событие" : "Инцидент безопасности"}</strong>
                <span>Пользователь: ${attempt.username || "неизвестно"}</span>
                <span>IP: ${attempt.ip_address || "---"}</span>
                <span>Локация: ${formatLocation(attempt)}</span>
                <span>Точность: ${coordinates?.precision || "нет координат"}</span>
                <span>Тип атаки: ${formatAttackTypeLabel(attempt.attack_type)}</span>
                <span>Угроза: ${formatThreatLabel(attempt.threat_level)}</span>
                ${sourceText ? `<span>Источник: ${sourceText}</span>` : ""}
                <span class="popup-muted">Время: ${formatDateTime(attempt.attempt_time || attempt.timestamp || attempt.created_at)}</span>
            </div>
        `;
    };

    const clearMarkers = () => {
        mapMarkers.forEach((marker) => marker.remove());
        mapMarkers = [];
    };

    const initAttackMap = () => {
        const mapElement = byId("attackMap");
        if (!mapElement || !window.maplibregl || attackMap) {
            return;
        }

        attackMap = new maplibregl.Map({
            container: mapElement,
            style: MAP_STYLE,
            center: [0, 20],
            zoom: 1.6,
            maxZoom: 8,
            minZoom: 1,
            renderWorldCopies: true,
        });

        attackMap.addControl(new maplibregl.NavigationControl({ showCompass: false }), "top-right");
        if (attackMap.dragRotate) {
            attackMap.dragRotate.disable();
        }
        if (attackMap.touchPitch) {
            attackMap.touchPitch.disable();
        }

        attackMap.on("load", () => {
            mapReady = true;
            renderAttackMap(mapAttempts);
            setTimeout(() => attackMap.resize(), 250);
        });

        attackMap.on("error", (event) => {
            console.error("Ошибка MapLibre:", event?.error || event);
        });

        window.addEventListener("resize", () => {
            if (attackMap) {
                attackMap.resize();
            }
        });
    };

    const renderAttackMap = (attempts, options = {}) => {
        initAttackMap();

        const items = Array.isArray(attempts) ? attempts : [];
        updateMetrics(items);

        if (!attackMap || !mapReady) {
            return;
        }

        clearMarkers();

        const bounds = new maplibregl.LngLatBounds();
        let plottedCount = 0;
        let latestCoordinates = null;

        items.forEach((attempt, index) => {
            const coordinates = resolveCoordinates(attempt);
            if (!coordinates) {
                return;
            }

            const exact = hasExactCoordinates(attempt);
            const marker = new maplibregl.Marker({
                element: createMarkerElement(attempt, exact),
                anchor: "center",
            })
                .setLngLat([coordinates.longitude, coordinates.latitude])
                .setPopup(
                    new maplibregl.Popup({
                        offset: 18,
                        closeButton: false,
                        closeOnMove: true,
                        maxWidth: "360px",
                    }).setHTML(createMapPopupHtml(attempt))
                )
                .addTo(attackMap);

            mapMarkers.push(marker);
            bounds.extend([coordinates.longitude, coordinates.latitude]);
            plottedCount += 1;

            if (index === 0) {
                latestCoordinates = [coordinates.longitude, coordinates.latitude];
            }
        });

        if (plottedCount === 0) {
            setMapEmptyState(true);
            return;
        }

        setMapEmptyState(false);

        if (options.panToLatest && latestCoordinates) {
            attackMap.easeTo({
                center: latestCoordinates,
                zoom: Math.max(attackMap.getZoom(), 3.4),
                duration: 1200,
            });
            return;
        }

        attackMap.fitBounds(bounds, {
            padding: 64,
            maxZoom: 4.6,
            duration: 1200,
        });
    };

    const fetchJson = async (path) => {
        const response = await fetch(`${apiBase}${path}`);
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}`);
        }
        return response.json();
    };

    const loadAttackMapData = async () => {
        try {
            const data = await fetchJson("/api/attack-map?limit=200");
            if (data.success) {
                mapAttempts = data.data || [];
                renderAttackMap(mapAttempts);
                updateLastUpdate();
            }
        } catch (error) {
            console.error("Ошибка загрузки карты:", error);
            setMapEmptyState(true, "Карта временно недоступна. Попробуй обновить данные позже.");
        }
    };

    const pushRealtimeAttempt = (attempt) => {
        mapAttempts.unshift(attempt);
        mapAttempts = mapAttempts.slice(0, 200);
        renderAttackMap(mapAttempts, { panToLatest: true });
        updateLastUpdate();
    };

    const handleWebSocketMessage = (message) => {
        if (!message?.type) {
            return;
        }

        if (message.type === "init") {
            return;
        }

        if ((message.type === "login_attempt" || message.type === "security_event") && message.data) {
            pushRealtimeAttempt(message.data);
        }
    };

    const connectWebSocket = () => {
        if (ws) {
            ws.close();
        }

        ws = new WebSocket(wsUrl);
        ws.onopen = () => {
            updateStreamStatus(true);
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
            updateStreamStatus(false);
        };
        ws.onclose = () => {
            updateStreamStatus(false);
            if (reconnectTimer) {
                clearTimeout(reconnectTimer);
            }
            reconnectTimer = setTimeout(connectWebSocket, 5000);
        };
    };

    window.addEventListener("load", () => {
        initAttackMap();
        updateStreamStatus(false);
        loadAttackMapData();
        connectWebSocket();
        refreshTimer = setInterval(loadAttackMapData, 30000);
    });
})();
