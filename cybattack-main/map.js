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
            "carto-light-raster": {
                type: "raster",
                tiles: ["https://basemaps.cartocdn.com/light_all/{z}/{x}/{y}.png"],
                tileSize: 256,
                minzoom: 0,
                maxzoom: 20,
                attribution: "© OpenStreetMap contributors © CARTO",
            },
        },
        layers: [
            {
                id: "carto-light-raster-layer",
                type: "raster",
                source: "carto-light-raster",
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
    let hasFittedBounds = false;

    const countryCoordinates = {
        Netherlands: [52.3676, 4.9041],
        "The Netherlands": [52.3676, 4.9041],
        Russia: [55.7558, 37.6173],
        "Russian Federation": [55.7558, 37.6173],
        "United States": [38.9072, -77.0369],
        "United States of America": [38.9072, -77.0369],
        Germany: [52.52, 13.405],
        France: [48.8566, 2.3522],
        "United Kingdom": [51.5072, -0.1276],
        Poland: [52.2297, 21.0122],
        Finland: [60.1699, 24.9384],
        Sweden: [59.3293, 18.0686],
        China: [39.9042, 116.4074],
        India: [28.6139, 77.209],
        Brazil: [-15.7939, -47.8828],
        Canada: [45.4215, -75.6972],
        Japan: [35.6762, 139.6503],
        "South Korea": [37.5665, 126.978],
        Turkey: [39.9334, 32.8597],
        Ukraine: [50.4501, 30.5234],
        Kazakhstan: [51.1694, 71.4491],
        "Republic of Lithuania": [54.6872, 25.2797],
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
        demo_web: "Демо web-журнал",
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
        path_scanning: "Сканирование путей",
        suspicious_404_burst: "Всплеск 404",
        high_request_rate: "Всплеск запросов",
        service_probe: "Проверка сервисов",
    };

    const severityLabels = {
        critical: "Критический",
        high: "Высокий",
        medium: "Средний",
        low: "Низкий",
        unknown: "Неизвестно",
    };

    logSourceLabels.nginx_access = "Журнал Nginx access";
    logSourceLabels.apache_access = "Журнал Apache access";
    logSourceLabels.web_access = "Веб access log";
    attackTypeLabels.web_request = "Веб-запрос";
    attackTypeLabels.account_targeting = "Атака на учетную запись";

    const byId = (id) => document.getElementById(id);

    const setText = (id, value) => {
        const element = byId(id);
        if (element) {
            element.textContent = value;
        }
    };

    const getAttemptIdentity = (attempt) => {
        if (attempt?.id !== undefined && attempt?.id !== null) {
            return `id:${attempt.id}`;
        }

        return [
            attempt?.ip_address || "",
            attempt?.username || "",
            attempt?.attempt_time || attempt?.timestamp || attempt?.created_at || "",
            attempt?.attack_type || "",
            attempt?.country || "",
        ].join("|");
    };

    const normalizeAttempts = (attempts) => {
        const seen = new Set();
        const uniqueItems = [];

        (Array.isArray(attempts) ? attempts : []).forEach((attempt) => {
            const key = getAttemptIdentity(attempt);
            if (!key || seen.has(key)) {
                return;
            }

            seen.add(key);
            uniqueItems.push(attempt);
        });

        return uniqueItems;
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
        const country = String(attempt?.country || "").trim();
        const countryCenter = countryCoordinates[country];
        if (countryCenter) {
            return {
                latitude: countryCenter[0],
                longitude: countryCenter[1],
                precision: "опорная точка страны",
                mode: "country",
            };
        }

        if (hasExactCoordinates(attempt)) {
            return {
                latitude: Number(attempt.latitude),
                longitude: Number(attempt.longitude),
                precision: "координаты из журнала",
                mode: "exact",
            };
        }

        return null;
    };

    const formatLocation = (attempt) => countryLabels[attempt?.country] || attempt?.country || "Неизвестно";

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
        const items = normalizeAttempts(attempts);
        const plotted = items.filter((attempt) => resolveCoordinates(attempt));
        const stableCountryCount = plotted.filter((attempt) => resolveCoordinates(attempt)?.mode === "country").length;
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
        setText("mapExactValue", stableCountryCount);
        setText(
            "mapExactCopy",
            stableCountryCount > 0
                ? "Точки показаны по устойчивой привязке к стране."
                : "Привязка по стране появится после новых событий."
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
        const exactLocationText = coordinates?.mode === "exact" && attempt?.city
            ? `${attempt.city}, ${formatLocation(attempt)}`
            : formatLocation(attempt);

        return `
            <div class="attack-map-popup">
                <strong>${isSuccessful(attempt) ? "Успешное событие" : "Инцидент безопасности"}</strong>
                <span>Пользователь: ${attempt.username || "неизвестно"}</span>
                <span>IP: ${attempt.ip_address || "---"}</span>
                <span>Локация: ${exactLocationText}</span>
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

        const items = normalizeAttempts(attempts);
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

            const exact = coordinates.mode === "exact";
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
            hasFittedBounds = false;
            return;
        }

        setMapEmptyState(false);

        if (options.preserveView) {
            return;
        }

        if (!hasFittedBounds) {
            attackMap.fitBounds(bounds, {
                padding: 64,
                maxZoom: 4.6,
                duration: 0,
            });
            hasFittedBounds = true;
            return;
        }

        if (options.panToLatest && latestCoordinates) {
            attackMap.easeTo({
                center: latestCoordinates,
                zoom: Math.max(attackMap.getZoom(), 3.4),
                duration: 0,
            });
        }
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
                mapAttempts = normalizeAttempts(data.data || []);
                renderAttackMap(mapAttempts);
                updateLastUpdate();
            }
        } catch (error) {
            console.error("Ошибка загрузки карты:", error);
            setMapEmptyState(true, "Карта временно недоступна. Попробуй обновить данные позже.");
        }
    };

    const pushRealtimeAttempt = (attempt) => {
        mapAttempts = normalizeAttempts([attempt, ...mapAttempts]).slice(0, 200);
        renderAttackMap(mapAttempts, { preserveView: true });
        updateLastUpdate();
    };

    const handleWebSocketMessage = (message) => {
        if (!message?.type) {
            return;
        }

        if (message.type === "init") {
            return;
        }

        if (message.type === "login_attempt" && message.data) {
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
