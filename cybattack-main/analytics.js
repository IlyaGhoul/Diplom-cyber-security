(() => {
    const apiBase = typeof window.CYBER_VIS_API_BASE !== "undefined"
        ? window.CYBER_VIS_API_BASE.replace(/\/$/, "")
        : `${location.protocol}//${location.host}`;

    const numberFormat = new Intl.NumberFormat("ru-RU");
    const charts = new Map();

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
        const parsed = value instanceof Date ? value : new Date(value);
        if (Number.isNaN(parsed.getTime())) {
            return "нет данных";
        }

        return parsed.toLocaleString("ru-RU", {
            day: "2-digit",
            month: "2-digit",
            year: "numeric",
            hour: "2-digit",
            minute: "2-digit",
        });
    };

    const formatShortDate = (value) => {
        const parsed = value instanceof Date ? value : new Date(value);
        if (Number.isNaN(parsed.getTime())) {
            return "нет данных";
        }

        return parsed.toLocaleDateString("ru-RU", {
            day: "2-digit",
            month: "short",
            year: "numeric",
        });
    };

    const formatShortTime = (value) => {
        const parsed = value instanceof Date ? value : new Date(value);
        if (Number.isNaN(parsed.getTime())) {
            return "--:--";
        }

        return parsed.toLocaleTimeString("ru-RU", {
            hour: "2-digit",
            minute: "2-digit",
        });
    };

    const addHours = (date, hours) => new Date(date.getTime() + hours * 60 * 60 * 1000);

    const startOfHour = (date) => {
        const bucket = new Date(date);
        bucket.setMinutes(0, 0, 0);
        return bucket;
    };

    const formatHourRange = (date) => {
        const start = startOfHour(date);
        const end = addHours(start, 1);
        return `${formatShortTime(start)}–${formatShortTime(end)}`;
    };

    const formatHourLabel = (date) => {
        const parsed = date instanceof Date ? date : new Date(date);
        if (Number.isNaN(parsed.getTime())) {
            return "нет данных";
        }

        return parsed.toLocaleString("ru-RU", {
            day: "2-digit",
            month: "short",
            hour: "2-digit",
            minute: "2-digit",
        });
    };

    const compactLabel = (value, limit = 18) => {
        const text = String(value || "нет данных").trim();
        return text.length > limit ? `${text.slice(0, limit - 1)}…` : text;
    };

    const fetchPayload = async (path, fallback) => {
        try {
            const response = await fetch(`${apiBase}${path}`);
            if (!response.ok) {
                throw new Error(`HTTP ${response.status}`);
            }

            const payload = await response.json();
            if (!payload?.success) {
                throw new Error("API returned success=false");
            }

            return payload.data ?? fallback;
        } catch (error) {
            console.error(`Ошибка загрузки ${path}:`, error);
            return fallback;
        }
    };

    const parseAttemptDate = (attempt) => {
        const parsed = new Date(attempt?.attempt_time || attempt?.timestamp || attempt?.created_at || 0);
        return Number.isNaN(parsed.getTime()) ? null : parsed;
    };

    const isFailedAttempt = (attempt) => !(
        attempt?.success === true
        || attempt?.success === 1
        || attempt?.success === "1"
    );

    const isHighRiskAttempt = (attempt) => {
        const severity = String(attempt?.threat_level || "").toLowerCase();
        return severity === "high" || severity === "critical";
    };

    const formatLogSource = (value) => {
        const labels = {
            api_login: "API авторизации",
            demo_security: "Демо-журнал безопасности",
            manual_test: "Ручной тест",
            log_ingest: "Импорт журнала",
            windows_security: "Windows Security",
            linux_auth: "Linux auth",
        };
        return labels[value] || value || "Источник не указан";
    };

    const formatAttackType = (value) => {
        const labels = {
            successful_login: "Успешный вход",
            suspicious_success: "Подозрительный вход",
            failed_login: "Ошибка авторизации",
            brute_force: "Перебор паролей",
            password_spraying: "Распыление паролей",
            account_enumeration: "Перебор учетных записей",
        };
        return labels[value] || value || "Событие";
    };

    const pickTopItem = (items, field) => (
        Array.isArray(items) && items.length > 0
            ? [...items].sort((left, right) => Number(right?.[field] ?? 0) - Number(left?.[field] ?? 0))[0]
            : null
    );

    const getLatestAttemptDate = (attempts) => {
        const parsed = (Array.isArray(attempts) ? attempts : [])
            .map(parseAttemptDate)
            .filter(Boolean)
            .sort((left, right) => right.getTime() - left.getTime());
        return parsed[0] || null;
    };

    const buildTimeline = (attempts) => {
        const buckets = new Map();

        (Array.isArray(attempts) ? attempts : []).forEach((attempt) => {
            const parsed = parseAttemptDate(attempt);
            if (!parsed) {
                return;
            }

            const hourStart = startOfHour(parsed).toISOString();
            const current = buckets.get(hourStart) || {
                date: startOfHour(parsed),
                total: 0,
                failed: 0,
                high: 0,
            };

            current.total += 1;
            current.failed += isFailedAttempt(attempt) ? 1 : 0;
            current.high += isHighRiskAttempt(attempt) ? 1 : 0;
            buckets.set(hourStart, current);
        });

        const ordered = [...buckets.values()].sort((left, right) => left.date.getTime() - right.date.getTime());
        const peak = pickTopItem(ordered, "total");

        return {
            buckets: ordered,
            labels: ordered.map((item) => formatHourLabel(item.date)),
            totals: ordered.map((item) => item.total),
            failed: ordered.map((item) => item.failed),
            high: ordered.map((item) => item.high),
            peak,
        };
    };

    const buildTopCountries = (attempts, limit = 6) => {
        const counts = new Map();

        (Array.isArray(attempts) ? attempts : []).forEach((attempt) => {
            const country = attempt?.country || "Неизвестно";
            counts.set(country, (counts.get(country) || 0) + 1);
        });

        return [...counts.entries()]
            .map(([label, count]) => ({ label, count }))
            .sort((left, right) => right.count - left.count)
            .slice(0, limit);
    };

    const buildWindowComparison = (attempts, latestDate, windowHours = 1) => {
        if (!latestDate) {
            return {
                current: { total: 0, failed: 0, high: 0 },
                previous: { total: 0, failed: 0, high: 0 },
                currentRange: "нет данных",
                previousRange: "нет данных",
            };
        }

        const windowMs = windowHours * 60 * 60 * 1000;
        const currentStart = new Date(latestDate.getTime() - windowMs);
        const previousStart = new Date(currentStart.getTime() - windowMs);

        const buildCounter = () => ({ total: 0, failed: 0, high: 0 });
        const current = buildCounter();
        const previous = buildCounter();

        (Array.isArray(attempts) ? attempts : []).forEach((attempt) => {
            const parsed = parseAttemptDate(attempt);
            if (!parsed) {
                return;
            }

            const target = parsed > currentStart && parsed <= latestDate
                ? current
                : (parsed > previousStart && parsed <= currentStart ? previous : null);

            if (!target) {
                return;
            }

            target.total += 1;
            target.failed += isFailedAttempt(attempt) ? 1 : 0;
            target.high += isHighRiskAttempt(attempt) ? 1 : 0;
        });

        return {
            current,
            previous,
            currentRange: `${formatShortTime(currentStart)}–${formatShortTime(latestDate)}`,
            previousRange: `${formatShortTime(previousStart)}–${formatShortTime(currentStart)}`,
        };
    };

    const describeDelta = (current, previous, unitLabel) => {
        if (current === 0 && previous === 0) {
            return `без изменений, ${unitLabel} не зафиксированы`;
        }

        if (previous === 0 && current > 0) {
            return `новый всплеск: ${formatNumber(current)} ${unitLabel}`;
        }

        const diff = current - previous;
        const percent = Math.round((diff / previous) * 100);

        if (diff === 0) {
            return `без изменений к предыдущему окну`;
        }

        const sign = percent > 0 ? "+" : "";
        return `${sign}${percent}% к предыдущему окну`;
    };

    const renderAccountsList = (accounts) => {
        const container = byId("accountsList");
        if (!container) {
            return;
        }

        const items = Array.isArray(accounts) ? accounts.slice(0, 5) : [];
        if (items.length === 0) {
            container.innerHTML = '<div class="analytics-empty">Подходящих учетных записей в текущей выборке нет.</div>';
            return;
        }

        const maxValue = Math.max(...items.map((item) => Number(item?.total_events ?? 0)), 1);
        container.innerHTML = items.map((item) => {
            const width = Math.max(18, Math.round((Number(item?.total_events ?? 0) / maxValue) * 100));
            return `
                <article class="analytics-ranked-item">
                    <div class="analytics-ranked-head">
                        <div>
                            <h3 class="analytics-ranked-title">${escapeHtml(item?.username || "не указано")}</h3>
                            <p class="analytics-ranked-meta">
                                ${formatNumber(item?.source_ips ?? 0)} IP-источников •
                                ${formatNumber(item?.failed_events ?? 0)} неудачных •
                                ${formatNumber(item?.successful_events ?? 0)} успешных
                            </p>
                        </div>
                        <strong class="analytics-ranked-value">${formatNumber(item?.total_events ?? 0)}</strong>
                    </div>
                    <div class="analytics-ranked-bar">
                        <span style="width: ${width}%"></span>
                    </div>
                </article>
            `;
        }).join("");
    };

    const getCssValue = (name, fallback) => {
        const value = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
        return value || fallback;
    };

    const registerPeakPlugin = () => {
        if (typeof Chart === "undefined" || window.__cyberVisPeakPluginRegistered) {
            return;
        }

        Chart.register({
            id: "cyberVisPeakLabel",
            afterDatasetsDraw(chart) {
                if (chart.canvas?.id !== "activityTimelineChart") {
                    return;
                }

                const meta = chart.getDatasetMeta(0);
                const dataset = chart.data?.datasets?.[0];
                if (!meta?.data?.length || !dataset?.data?.length) {
                    return;
                }

                let peakIndex = 0;
                dataset.data.forEach((value, index) => {
                    if (Number(value) > Number(dataset.data[peakIndex])) {
                        peakIndex = index;
                    }
                });

                const point = meta.data[peakIndex];
                if (!point) {
                    return;
                }

                const ctx = chart.ctx;
                const peakValue = dataset.data[peakIndex];
                const label = `пик ${peakValue}`;

                ctx.save();
                ctx.font = "700 12px Manrope, sans-serif";
                const textWidth = ctx.measureText(label).width;
                const boxWidth = textWidth + 18;
                const boxHeight = 28;
                const x = point.x - boxWidth / 2;
                const y = point.y - 42;

                ctx.fillStyle = "rgba(8, 17, 31, 0.92)";
                ctx.strokeStyle = getCssValue("--accent", "#38bdf8");
                ctx.lineWidth = 1;
                ctx.beginPath();
                if (typeof ctx.roundRect === "function") {
                    ctx.roundRect(x, y, boxWidth, boxHeight, 999);
                } else {
                    const radius = 14;
                    ctx.moveTo(x + radius, y);
                    ctx.lineTo(x + boxWidth - radius, y);
                    ctx.quadraticCurveTo(x + boxWidth, y, x + boxWidth, y + radius);
                    ctx.lineTo(x + boxWidth, y + boxHeight - radius);
                    ctx.quadraticCurveTo(x + boxWidth, y + boxHeight, x + boxWidth - radius, y + boxHeight);
                    ctx.lineTo(x + radius, y + boxHeight);
                    ctx.quadraticCurveTo(x, y + boxHeight, x, y + boxHeight - radius);
                    ctx.lineTo(x, y + radius);
                    ctx.quadraticCurveTo(x, y, x + radius, y);
                }
                ctx.fill();
                ctx.stroke();

                ctx.fillStyle = "#e8f1fb";
                ctx.textBaseline = "middle";
                ctx.fillText(label, x + 9, y + boxHeight / 2);
                ctx.restore();
            },
        });

        window.__cyberVisPeakPluginRegistered = true;
    };

    const updateChart = (key, canvasId, config) => {
        if (typeof Chart === "undefined") {
            return;
        }

        registerPeakPlugin();

        const canvas = byId(canvasId);
        if (!canvas) {
            return;
        }

        const existing = charts.get(key);
        if (existing) {
            existing.destroy();
        }

        charts.set(key, new Chart(canvas, config));
    };

    const renderTimelineChart = (timeline) => {
        updateChart("timeline", "activityTimelineChart", {
            type: "line",
            data: {
                labels: timeline.labels,
                datasets: [
                    {
                        label: "Все события",
                        data: timeline.totals,
                        borderColor: getCssValue("--accent", "#38bdf8"),
                        backgroundColor: "rgba(56, 189, 248, 0.16)",
                        fill: true,
                        tension: 0.35,
                        borderWidth: 3,
                        pointRadius: 3,
                        pointHoverRadius: 5,
                    },
                    {
                        label: "Неудачные",
                        data: timeline.failed,
                        borderColor: getCssValue("--danger", "#ef4444"),
                        backgroundColor: "transparent",
                        tension: 0.35,
                        borderWidth: 2,
                        borderDash: [6, 5],
                        pointRadius: 2,
                        pointHoverRadius: 4,
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                interaction: {
                    mode: "index",
                    intersect: false,
                },
                plugins: {
                    legend: {
                        labels: {
                            color: "#cfe7fb",
                            usePointStyle: true,
                            boxWidth: 12,
                            boxHeight: 12,
                        },
                    },
                    tooltip: {
                        backgroundColor: "rgba(8, 17, 31, 0.96)",
                        titleColor: "#f8fbff",
                        bodyColor: "#d8ebfb",
                        borderColor: "rgba(56, 189, 248, 0.22)",
                        borderWidth: 1,
                    },
                },
                scales: {
                    x: {
                        ticks: {
                            color: "#94a3b8",
                            maxRotation: 0,
                        },
                        grid: {
                            color: "rgba(148, 163, 184, 0.08)",
                        },
                    },
                    y: {
                        beginAtZero: true,
                        ticks: {
                            color: "#94a3b8",
                            precision: 0,
                        },
                        grid: {
                            color: "rgba(148, 163, 184, 0.12)",
                        },
                    },
                },
            },
        });
    };

    const renderAttackTypesChart = (attackTypes) => {
        const colorsByType = {
            successful_login: getCssValue("--success", "#22c55e"),
            failed_login: getCssValue("--danger", "#ef4444"),
            brute_force: getCssValue("--warning", "#f59e0b"),
            password_spraying: getCssValue("--accent", "#38bdf8"),
            suspicious_success: getCssValue("--violet", "#8b5cf6"),
            account_enumeration: "#f97316",
        };

        const items = (Array.isArray(attackTypes) ? attackTypes : []).map((item) => ({
            label: item?.label || formatAttackType(item?.key),
            value: Number(item?.count ?? 0),
            color: colorsByType[item?.key] || getCssValue("--accent", "#38bdf8"),
        }));

        updateChart("attackTypes", "attackTypesChart", {
            type: "doughnut",
            data: {
                labels: items.map((item) => item.label),
                datasets: [{
                    data: items.map((item) => item.value),
                    backgroundColor: items.map((item) => item.color),
                    borderColor: "rgba(8, 17, 31, 0.88)",
                    borderWidth: 4,
                    hoverOffset: 6,
                }],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: "66%",
                plugins: {
                    legend: {
                        position: "bottom",
                        labels: {
                            color: "#cfe7fb",
                            padding: 16,
                            usePointStyle: true,
                            boxWidth: 10,
                            boxHeight: 10,
                        },
                    },
                    tooltip: {
                        backgroundColor: "rgba(8, 17, 31, 0.96)",
                        titleColor: "#f8fbff",
                        bodyColor: "#d8ebfb",
                        borderColor: "rgba(56, 189, 248, 0.22)",
                        borderWidth: 1,
                    },
                },
            },
        });
    };

    const renderGeoChart = (countries) => {
        updateChart("geo", "geoChart", {
            type: "bar",
            data: {
                labels: countries.map((item) => item.label),
                datasets: [{
                    label: "События",
                    data: countries.map((item) => item.count),
                    backgroundColor: [
                        "rgba(56, 189, 248, 0.85)",
                        "rgba(99, 102, 241, 0.8)",
                        "rgba(14, 165, 233, 0.78)",
                        "rgba(234, 179, 8, 0.76)",
                        "rgba(239, 68, 68, 0.72)",
                        "rgba(34, 197, 94, 0.72)",
                    ],
                    borderRadius: 12,
                    borderSkipped: false,
                }],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                indexAxis: "y",
                plugins: {
                    legend: {
                        display: false,
                    },
                    tooltip: {
                        backgroundColor: "rgba(8, 17, 31, 0.96)",
                        titleColor: "#f8fbff",
                        bodyColor: "#d8ebfb",
                        borderColor: "rgba(56, 189, 248, 0.22)",
                        borderWidth: 1,
                    },
                },
                scales: {
                    x: {
                        beginAtZero: true,
                        ticks: {
                            color: "#94a3b8",
                            precision: 0,
                        },
                        grid: {
                            color: "rgba(148, 163, 184, 0.12)",
                        },
                    },
                    y: {
                        ticks: {
                            color: "#d8ebfb",
                        },
                        grid: {
                            display: false,
                        },
                    },
                },
            },
        });
    };

    const fillFallbackState = () => {
        setText("analyticsStatusCopy", "Backend временно недоступен. Аналитические блоки ждут восстановление API.");
        setText("timelineTakeaway", "Не удалось получить выборку из backend.");
        setText("attackTypesTakeaway", "Не удалось получить структуру потока.");
        setText("geoTakeaway", "Не удалось получить распределение источников.");
        setText("accountsTakeaway", "Не удалось получить список целевых учетных записей.");
    };

    const loadAnalytics = async () => {
        const [stats, summary, chartData, attempts, blockedIps] = await Promise.all([
            fetchPayload("/api/stats", {}),
            fetchPayload("/api/analytics/summary?limit=10", {
                log_sources: [],
                top_targeted_accounts: [],
                top_attacker_ips: [],
            }),
            fetchPayload("/api/chart_data", {
                total: {},
                attack_types: [],
            }),
            fetchPayload("/api/attempts?limit=120", []),
            fetchPayload("/api/blocked-ips", []),
        ]);

        const hasData = Array.isArray(attempts) && attempts.length > 0;
        if (!hasData) {
            fillFallbackState();
            return;
        }

        const latestAttempt = getLatestAttemptDate(attempts);
        const topSource = pickTopItem(summary?.log_sources, "count");
        const topAttackType = pickTopItem(chartData?.attack_types, "count");
        const topCountry = buildTopCountries(attempts, 1)[0] || null;
        const topAccount = pickTopItem(summary?.top_targeted_accounts, "total_events");
        const timeline = buildTimeline(attempts);
        const comparison = buildWindowComparison(attempts, latestAttempt, 1);
        const topCountries = buildTopCountries(attempts, 6);

        const totalEvents = Number(stats?.total_attempts ?? attempts.length);
        const successfulEvents = Number(stats?.successful ?? 0);
        const failedEvents = Number(stats?.failed ?? 0);
        const highRiskEvents = Number(stats?.high_severity ?? 0);
        const hostileIps = Number(stats?.hostile_ips ?? 0);
        const blockedCount = Array.isArray(blockedIps) ? blockedIps.length : 0;
        const dominantShare = totalEvents > 0 && topAttackType
            ? Math.round((Number(topAttackType.count ?? 0) / totalEvents) * 100)
            : 0;

        setText(
            "analyticsStatusCopy",
            `Backend доступен. Сводка построена по последней выборке; последнее событие — ${formatDateTime(latestAttempt)}.`
        );

        setText("snapshotLastSeen", formatShortTime(latestAttempt));
        setText("snapshotLastSeenCopy", formatShortDate(latestAttempt));
        setText("snapshotPeakWindow", timeline.peak ? formatHourRange(timeline.peak.date) : "--");
        setText(
            "snapshotPeakCopy",
            timeline.peak ? `${formatNumber(timeline.peak.total)} событий в пике` : "Пиковое окно не определено"
        );
        setText("snapshotSource", compactLabel(formatLogSource(topSource?.source), 18));
        setText(
            "snapshotSourceCopy",
            topSource ? `${formatNumber(topSource.count)} записей в выборке` : "Источник не определен"
        );
        setText("snapshotDominant", compactLabel(topAttackType?.label || formatAttackType(topAttackType?.key), 18));
        setText(
            "snapshotDominantCopy",
            topAttackType ? `${formatNumber(topAttackType.count)} событий` : "Тип не определен"
        );

        setText("kpiTotalEvents", formatNumber(totalEvents));
        setText("kpiTotalMeta", "Вся доступная выборка backend");
        setText("kpiTotalFoot", `${formatNumber(successfulEvents)} успешных • ${formatNumber(failedEvents)} неудачных`);

        setText("kpiHighRisk", formatNumber(highRiskEvents));
        setText("kpiHighRiskMeta", "События high и critical");
        setText("kpiHighRiskFoot", `${formatNumber(hostileIps)} hostile IP в выборке`);

        setText("kpiBlocked", formatNumber(blockedCount));
        setText("kpiBlockedMeta", blockedCount > 0 ? "Активные защитные меры" : "Блокировок сейчас нет");
        setText("kpiBlockedFoot", blockedCount > 0 ? "Реакция backend зафиксирована" : "Система не держит активных блокировок");

        setText("kpiWindow", formatNumber(comparison.current.total));
        setText("kpiWindowMeta", `Окно ${comparison.currentRange}`);
        setText("kpiWindowFoot", describeDelta(comparison.current.total, comparison.previous.total, "событий"));

        setText("timelineBadge", `Последнее окно: ${comparison.currentRange}`);
        setText("timelinePeakValue", timeline.peak ? formatHourRange(timeline.peak.date) : "--");
        setText("timelineFailedValue", formatNumber(comparison.current.failed));
        setText("timelineRiskValue", formatNumber(comparison.current.high));
        setText(
            "timelineTakeaway",
            timeline.peak
                ? `Пик зафиксирован в интервале ${formatHourRange(timeline.peak.date)}: ${formatNumber(timeline.peak.total)} событий, из них ${formatNumber(timeline.peak.failed)} неудачных.`
                : "Пиковый интервал пока не определен."
        );

        setText(
            "attackTypesBadge",
            topAttackType ? `${dominantShare}% потока занимает ${topAttackType.label || formatAttackType(topAttackType.key)}` : "Структура не определена"
        );
        setText(
            "attackTypesTakeaway",
            topAttackType
                ? `Доминирует сценарий «${topAttackType.label || formatAttackType(topAttackType.key)}» — ${formatNumber(topAttackType.count)} событий из ${formatNumber(totalEvents)}.`
                : "Доминирующий тип события не определен."
        );

        setText("changeEventsValue", formatNumber(comparison.current.total));
        setText("changeEventsCopy", describeDelta(comparison.current.total, comparison.previous.total, "событий"));
        setText("changeFailedValue", formatNumber(comparison.current.failed));
        setText("changeFailedCopy", describeDelta(comparison.current.failed, comparison.previous.failed, "неудачных входов"));
        setText("changeRiskValue", formatNumber(comparison.current.high));
        setText("changeRiskCopy", describeDelta(comparison.current.high, comparison.previous.high, "событий риска"));
        setText("changeBlockedValue", formatNumber(blockedCount));
        setText("changeBlockedCopy", blockedCount > 0 ? "Защитные меры активны" : "Новых блокировок не зафиксировано");

        setText("geoBadge", topCountry ? `${topCountry.label} • ${formatNumber(topCountry.count)}` : "Страна не определена");
        setText(
            "geoTakeaway",
            topCountry
                ? `Наибольшая активность идет из ${topCountry.label}: ${formatNumber(topCountry.count)} событий в текущей выборке.`
                : "Распределение по странам не определено."
        );

        setText("accountsBadge", topAccount ? `${topAccount.username} • ${formatNumber(topAccount.total_events)}` : "Нет выраженного лидера");
        setText(
            "accountsTakeaway",
            topAccount
                ? `Чаще других фигурирует учетная запись ${topAccount.username}: ${formatNumber(topAccount.total_events)} событий с ${formatNumber(topAccount.source_ips)} IP-источников.`
                : "Выраженного целевого аккаунта в выборке нет."
        );

        setText("routeRiskMeta", `${formatNumber(highRiskEvents)} событий`);
        setText("routeSourceMeta", `${formatNumber(stats?.unique_ips ?? 0)} источников`);
        setText("routeAccountsMeta", `${formatNumber(stats?.unique_users ?? 0)} аккаунтов`);
        setText("routeWindowMeta", `${formatNumber(comparison.current.total)} событий`);

        renderAccountsList(summary?.top_targeted_accounts);
        renderTimelineChart(timeline);
        renderAttackTypesChart(chartData?.attack_types || []);
        renderGeoChart(topCountries);
    };

    window.addEventListener("load", () => {
        loadAnalytics();
        window.setInterval(loadAnalytics, 30000);
    });
})();
