(() => {
    const apiBase = typeof window.CYBER_VIS_API_BASE !== "undefined"
        ? window.CYBER_VIS_API_BASE.replace(/\/$/, "")
        : `${location.protocol}//${location.host}`;
    const wsUrl = typeof window.CYBER_VIS_WS_URL !== "undefined"
        ? window.CYBER_VIS_WS_URL
        : (location.protocol === "https:"
            ? `wss://${location.host}/ws/monitor`
            : `ws://${location.host}/ws/monitor`);

    const numberFormat = new Intl.NumberFormat("ru-RU");
    const charts = new Map();
    const maxRealtimeAttempts = 180;
    const displayTimeZone = "Asia/Yekaterinburg";
    const zonedPartsFormatter = new Intl.DateTimeFormat("en-CA", {
        timeZone: displayTimeZone,
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hourCycle: "h23",
    });

    let ws = null;
    let reconnectTimer = null;
    let isSocketConnected = false;
    let latestStats = {};
    let latestAttempts = [];
    let latestBlockedIps = [];

    const byId = (id) => document.getElementById(id);

    const setText = (id, value) => {
        const element = byId(id);
        if (element) {
            element.textContent = value;
        }
    };

    const formatNumber = (value) => numberFormat.format(Number(value || 0));

    const formatDateTime = (value) => {
        const parsed = value instanceof Date ? value : new Date(value);
        if (Number.isNaN(parsed.getTime())) {
            return "нет данных";
        }

        return parsed.toLocaleString("ru-RU", {
            timeZone: displayTimeZone,
            day: "2-digit",
            month: "2-digit",
            year: "numeric",
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit",
        });
    };

    const formatShortDate = (value) => {
        const parsed = value instanceof Date ? value : new Date(value);
        if (Number.isNaN(parsed.getTime())) {
            return "нет данных";
        }

        return parsed.toLocaleDateString("ru-RU", {
            timeZone: displayTimeZone,
            day: "2-digit",
            month: "short",
        });
    };

    const getZoneParts = (value) => {
        const parsed = value instanceof Date ? value : new Date(value);
        if (Number.isNaN(parsed.getTime())) {
            return null;
        }

        const parts = Object.fromEntries(
            zonedPartsFormatter
                .formatToParts(parsed)
                .filter((part) => part.type !== "literal")
                .map((part) => [part.type, part.value])
        );

        return {
            year: parts.year,
            month: parts.month,
            day: parts.day,
            hour: parts.hour,
            minute: parts.minute,
            second: parts.second,
        };
    };

    const formatHour = (hour) => `${String(hour).padStart(2, "0")}:00`;

    const formatHourBand = (hour) => `${formatHour(hour)}–${formatHour((hour + 1) % 24)}`;

    const formatHourRange = (date) => {
        const parts = getZoneParts(date);
        if (!parts) {
            return "нет данных";
        }

        const startHour = Number(parts.hour);
        const endHour = (startHour + 1) % 24;
        return `${String(startHour).padStart(2, "0")}:00–${String(endHour).padStart(2, "0")}:00`;
    };

    const compactLabel = (value, limit = 20) => {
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
            manual_test: "Ручной тест",
            log_ingest: "Импорт журнала",
            windows_security: "Windows Security",
            linux_auth: "Linux auth",
        };
        return labels[value] || value || "Источник не указан";
    };

    const formatClientType = (value) => {
        const labels = {
            desktop: "Десктопный клиент",
            log_agent: "Агент журналов",
            web: "Веб-клиент",
        };
        return labels[value] || value || "Не указан";
    };

    const formatServiceName = (value) => {
        const labels = {
            sshd: "SSH / sshd",
            windows_security: "Windows Security",
        };
        return labels[value] || value || "Сервис не указан";
    };

    const getChannelLabel = (attempt) => {
        if (attempt?.client_type) {
            return formatClientType(attempt.client_type);
        }

        if (attempt?.log_source) {
            return formatLogSource(attempt.log_source);
        }

        return "Не указано";
    };

    const getContextLabel = (attempt) => {
        if (attempt?.service_name) {
            return formatServiceName(attempt.service_name);
        }

        if (attempt?.client_type) {
            return `Интерактивный поток / ${formatClientType(attempt.client_type)}`;
        }

        if (attempt?.log_source) {
            return `Журнал / ${formatLogSource(attempt.log_source)}`;
        }

        return "Неопределённый контекст";
    };

    const pickTopItem = (items, field) => (
        Array.isArray(items) && items.length > 0
            ? [...items].sort((left, right) => Number(right?.[field] ?? 0) - Number(left?.[field] ?? 0))[0]
            : null
    );

    const getCssValue = (name, fallback) => {
        const value = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
        return value || fallback;
    };

    const getLatestAttemptDate = (attempts) => {
        const parsed = (Array.isArray(attempts) ? attempts : [])
            .map(parseAttemptDate)
            .filter(Boolean)
            .sort((left, right) => right.getTime() - left.getTime());
        return parsed[0] || null;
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
            attempt?.log_source || "",
            attempt?.reason || "",
        ].join("|");
    };

    const normalizeAttempts = (attempts, limit = maxRealtimeAttempts) => {
        const unique = new Map();

        (Array.isArray(attempts) ? attempts : []).forEach((attempt) => {
            if (!attempt) {
                return;
            }

            const key = getAttemptKey(attempt);
            if (!unique.has(key)) {
                unique.set(key, attempt);
            }
        });

        return [...unique.values()]
            .sort((left, right) => {
                const leftDate = parseAttemptDate(left);
                const rightDate = parseAttemptDate(right);
                return (rightDate?.getTime() || 0) - (leftDate?.getTime() || 0);
            })
            .slice(0, limit);
    };

    const mergeAttempt = (attempt) => {
        const attemptKey = getAttemptKey(attempt);
        const alreadyExists = latestAttempts.some((item) => getAttemptKey(item) === attemptKey);
        if (alreadyExists) {
            return false;
        }

        latestAttempts = normalizeAttempts([attempt, ...latestAttempts]);
        return true;
    };

    const buildTimeline = (attempts) => {
        const buckets = new Map();

        (Array.isArray(attempts) ? attempts : []).forEach((attempt) => {
            const parsed = parseAttemptDate(attempt);
            if (!parsed) {
                return;
            }

            const parts = getZoneParts(parsed);
            if (!parts) {
                return;
            }

            const key = `${parts.year}-${parts.month}-${parts.day}T${parts.hour}`;
            const item = buckets.get(key) || {
                key,
                date: parsed,
                total: 0,
                failed: 0,
            };

            item.total += 1;
            item.failed += isFailedAttempt(attempt) ? 1 : 0;
            buckets.set(key, item);
        });

        const ordered = [...buckets.values()].sort((left, right) => left.key.localeCompare(right.key));
        return {
            items: ordered,
            labels: ordered.map((item) => item.date.toLocaleString("ru-RU", {
                timeZone: displayTimeZone,
                day: "2-digit",
                month: "short",
                hour: "2-digit",
                minute: "2-digit",
            })),
            totals: ordered.map((item) => item.total),
            failed: ordered.map((item) => item.failed),
            peak: pickTopItem(ordered, "total"),
        };
    };

    const buildDaySeries = (attempts) => {
        const buckets = new Map();

        (Array.isArray(attempts) ? attempts : []).forEach((attempt) => {
            const parsed = parseAttemptDate(attempt);
            if (!parsed) {
                return;
            }

            const parts = getZoneParts(parsed);
            if (!parts) {
                return;
            }

            const key = `${parts.year}-${parts.month}-${parts.day}`;
            const item = buckets.get(key) || {
                key,
                date: parsed,
                total: 0,
                high: 0,
            };

            item.total += 1;
            item.high += isHighRiskAttempt(attempt) ? 1 : 0;
            buckets.set(key, item);
        });

        const ordered = [...buckets.values()].sort((left, right) => left.key.localeCompare(right.key));
        return {
            items: ordered,
            labels: ordered.map((item) => formatShortDate(item.date)),
            totals: ordered.map((item) => item.total),
            high: ordered.map((item) => item.high),
            peak: pickTopItem(ordered, "total"),
        };
    };

    const buildTopCountries = (attempts, limit = 6) => {
        const counts = new Map();

        (Array.isArray(attempts) ? attempts : []).forEach((attempt) => {
            const country = attempt?.country || "Неизвестно";
            counts.set(country, (counts.get(country) || 0) + 1);
        });

        const items = [...counts.entries()]
            .map(([label, count]) => ({ label, count }))
            .sort((left, right) => right.count - left.count)
            .slice(0, limit);

        return {
            items,
            peak: items[0] || null,
            totalCount: counts.size,
        };
    };

    const buildHoursSeries = (attempts) => {
        const items = Array.from({ length: 24 }, (_, hour) => ({
            hour,
            label: formatHour(hour),
            count: 0,
        }));

        (Array.isArray(attempts) ? attempts : []).forEach((attempt) => {
            const parsed = parseAttemptDate(attempt);
            if (!parsed) {
                return;
            }

            const parts = getZoneParts(parsed);
            if (!parts) {
                return;
            }

            items[Number(parts.hour)].count += 1;
        });

        const peak = pickTopItem(items, "count");
        return {
            items,
            peak,
            activeHours: items.filter((item) => item.count > 0).length,
        };
    };

    const buildChannelsSeries = (attempts) => {
        const counts = new Map();

        (Array.isArray(attempts) ? attempts : []).forEach((attempt) => {
            const label = getChannelLabel(attempt);
            counts.set(label, (counts.get(label) || 0) + 1);
        });

        const items = [...counts.entries()]
            .map(([label, count]) => ({ label, count }))
            .sort((left, right) => right.count - left.count);

        return {
            items,
            peak: items[0] || null,
            totalCount: counts.size,
        };
    };

    const buildContextsSeries = (attempts, limit = 6) => {
        const counts = new Map();

        (Array.isArray(attempts) ? attempts : []).forEach((attempt) => {
            const label = getContextLabel(attempt);
            counts.set(label, (counts.get(label) || 0) + 1);
        });

        const items = [...counts.entries()]
            .map(([label, count]) => ({ label, count }))
            .sort((left, right) => right.count - left.count)
            .slice(0, limit);

        return {
            items,
            peak: items[0] || null,
            totalCount: counts.size,
        };
    };

    const buildWindowComparison = (attempts, latestDate, windowHours = 1) => {
        if (!latestDate) {
            return {
                current: { total: 0 },
                previous: { total: 0 },
                currentRange: "нет данных",
            };
        }

        const windowMs = windowHours * 60 * 60 * 1000;
        const currentStart = new Date(latestDate.getTime() - windowMs);
        const previousStart = new Date(currentStart.getTime() - windowMs);
        const current = { total: 0 };
        const previous = { total: 0 };

        (Array.isArray(attempts) ? attempts : []).forEach((attempt) => {
            const parsed = parseAttemptDate(attempt);
            if (!parsed) {
                return;
            }

            if (parsed > currentStart && parsed <= latestDate) {
                current.total += 1;
            } else if (parsed > previousStart && parsed <= currentStart) {
                previous.total += 1;
            }
        });

        return {
            current,
            previous,
            currentRange: `${currentStart.toLocaleTimeString("ru-RU", { timeZone: displayTimeZone, hour: "2-digit", minute: "2-digit" })}–${latestDate.toLocaleTimeString("ru-RU", { timeZone: displayTimeZone, hour: "2-digit", minute: "2-digit" })}`,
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
        if (diff === 0) {
            return "без изменений к предыдущему окну";
        }

        const percent = Math.round((diff / previous) * 100);
        const sign = percent > 0 ? "+" : "";
        return `${sign}${percent}% к предыдущему окну`;
    };

    const registerPeakPlugin = () => {
        if (typeof Chart === "undefined" || window.__cyberVisPeakPluginRegistered) {
            return;
        }

        Chart.register({
            id: "cyberVisTimelinePeak",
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

                return;

                const ctx = chart.ctx;
                const label = `пик ${dataset.data[peakIndex]}`;
                const width = ctx.measureText(label).width + 18;
                const height = 28;
                const x = point.x - width / 2;
                const y = point.y - 42;

                ctx.save();
                ctx.font = "700 12px Manrope, sans-serif";
                ctx.fillStyle = "rgba(8, 17, 31, 0.92)";
                ctx.strokeStyle = getCssValue("--accent", "#38bdf8");
                ctx.lineWidth = 1;
                ctx.beginPath();
                if (typeof ctx.roundRect === "function") {
                    ctx.roundRect(x, y, width, height, 999);
                }
                ctx.fill();
                ctx.stroke();
                ctx.fillStyle = "#e8f1fb";
                ctx.textBaseline = "middle";
                ctx.fillText(label, x + 9, y + height / 2);
                ctx.restore();
            },
        });

        window.__cyberVisPeakPluginRegistered = true;
    };

    const updateChart = (key, canvasId, config) => {
        if (typeof Chart === "undefined") {
            return;
        }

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
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        labels: {
                            color: "#cfe7fb",
                            usePointStyle: true,
                            boxWidth: 12,
                            boxHeight: 12,
                        },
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

    const renderDaysChart = (days) => {
        updateChart("days", "daysChart", {
            type: "bar",
            data: {
                labels: days.labels,
                datasets: [
                    {
                        label: "Все события",
                        data: days.totals,
                        backgroundColor: "rgba(56, 189, 248, 0.78)",
                        borderRadius: 10,
                        borderSkipped: false,
                        order: 2,
                    },
                    {
                        label: "Высокий риск",
                        data: days.high,
                        type: "line",
                        borderColor: getCssValue("--danger", "#ef4444"),
                        backgroundColor: "transparent",
                        borderWidth: 3,
                        tension: 0.35,
                        pointRadius: 4,
                        pointHoverRadius: 5,
                        pointBackgroundColor: getCssValue("--danger", "#ef4444"),
                        pointBorderColor: "#f8fbff",
                        pointBorderWidth: 1.5,
                        fill: false,
                        order: 1,
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        labels: {
                            color: "#cfe7fb",
                            usePointStyle: true,
                        },
                    },
                },
                scales: {
                    x: {
                        ticks: {
                            color: "#94a3b8",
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

    const renderGeoChart = (series) => {
        updateChart("geo", "geoChart", {
            type: "bar",
            data: {
                labels: series.items.map((item) => compactLabel(item.label, 20)),
                datasets: [{
                    label: "События",
                    data: series.items.map((item) => item.count),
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

    const renderHoursChart = (series) => {
        updateChart("hours", "hoursChart", {
            type: "bar",
            data: {
                labels: series.items.map((item) => item.label),
                datasets: [{
                    label: "События",
                    data: series.items.map((item) => item.count),
                    backgroundColor: "rgba(139, 92, 246, 0.78)",
                    borderRadius: 8,
                    borderSkipped: false,
                }],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        display: false,
                    },
                },
                scales: {
                    x: {
                        ticks: {
                            color: "#94a3b8",
                            maxRotation: 0,
                            autoSkip: true,
                            maxTicksLimit: 8,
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

    const renderChannelsChart = (series) => {
        updateChart("channels", "channelsChart", {
            type: "doughnut",
            data: {
                labels: series.items.map((item) => item.label),
                datasets: [{
                    data: series.items.map((item) => item.count),
                    backgroundColor: [
                        getCssValue("--accent", "#38bdf8"),
                        getCssValue("--violet", "#8b5cf6"),
                        getCssValue("--warning", "#f59e0b"),
                        getCssValue("--success", "#22c55e"),
                        getCssValue("--danger", "#ef4444"),
                    ],
                    borderColor: "rgba(8, 17, 31, 0.88)",
                    borderWidth: 4,
                }],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: "64%",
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
                },
            },
        });
    };

    const renderContextsChart = (series) => {
        updateChart("contexts", "contextsChart", {
            type: "bar",
            data: {
                labels: series.items.map((item) => compactLabel(item.label, 24)),
                datasets: [{
                    label: "События",
                    data: series.items.map((item) => item.count),
                    backgroundColor: "rgba(16, 185, 129, 0.78)",
                    borderRadius: 10,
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

    const updateAnalyticsStatus = (latestAttempt) => {
        if (isSocketConnected) {
            setText(
                "analyticsStatusCopy",
                latestAttempt
                    ? `Поток онлайн • ${formatDateTime(latestAttempt)}`
                    : "Поток онлайн • ожидание событий"
            );
            return;
        }

        setText(
            "analyticsStatusCopy",
            latestAttempt
                ? `Последняя синхронизация • ${formatDateTime(latestAttempt)}`
                : "Подключаюсь к потоку"
        );
    };

    const renderAnalytics = () => {
        const attempts = latestAttempts;
        const stats = latestStats;
        const blockedIps = latestBlockedIps;
        const latestAttempt = getLatestAttemptDate(attempts);
        const timeline = buildTimeline(attempts);
        const days = buildDaySeries(attempts);
        const countries = buildTopCountries(attempts, 6);
        const hours = buildHoursSeries(attempts);
        const channels = buildChannelsSeries(attempts);
        const contexts = buildContextsSeries(attempts, 6);
        const comparison = buildWindowComparison(attempts, latestAttempt, 1);

        const totalEvents = Number(stats?.total_attempts ?? attempts.length);
        const successfulEvents = Number(stats?.successful ?? 0);
        const failedEvents = Number(stats?.failed ?? 0);
        const highRiskEvents = Number(stats?.high_severity ?? 0);
        const blockedCount = Array.isArray(blockedIps) ? blockedIps.length : 0;

        updateAnalyticsStatus(latestAttempt);

        setText("kpiTotalEvents", formatNumber(totalEvents));
        setText("kpiTotalMeta", attempts.length > 0 ? "Вся доступная выборка сервера" : "Ожидание входящих событий");
        setText("kpiTotalFoot", `${formatNumber(successfulEvents)} успешных • ${formatNumber(failedEvents)} неудачных`);

        setText("kpiHighRisk", formatNumber(highRiskEvents));
        setText("kpiHighRiskMeta", "События high и critical");
        setText("kpiHighRiskFoot", `${formatNumber(stats?.hostile_ips ?? 0)} hostile IP в выборке`);

        setText("kpiBlocked", formatNumber(blockedCount));
        setText("kpiBlockedMeta", blockedCount > 0 ? "Активные защитные меры" : "Блокировок сейчас нет");
        setText("kpiBlockedFoot", blockedCount > 0 ? "Список блокировок обновляется в потоке" : "Новых блокировок не зафиксировано");

        setText("kpiWindow", formatNumber(comparison.current.total));
        setText("kpiWindowMeta", `Окно ${comparison.currentRange}`);
        setText("kpiWindowFoot", describeDelta(comparison.current.total, comparison.previous.total, "событий"));

        setText(
            "timelineBadge",
            timeline.peak ? `${formatNumber(timeline.peak.total)} событий в пике` : "Ожидание событий"
        );
        setText("timelinePeakValue", timeline.peak ? formatHourRange(timeline.peak.date) : "--");
        setText("timelineFailedValue", formatNumber(timeline.peak?.failed ?? 0));

        setText(
            "daysBadge",
            days.peak ? `${formatShortDate(days.peak.date)} • ${formatNumber(days.peak.total)}` : "Ожидание событий"
        );
        setText("daysPeakValue", days.peak ? formatShortDate(days.peak.date) : "--");
        setText("daysActiveValue", formatNumber(days.items.length));

        setText(
            "geoBadge",
            countries.peak ? `${compactLabel(countries.peak.label, 16)} • ${formatNumber(countries.peak.count)}` : "Ожидание событий"
        );
        setText("geoTopValue", compactLabel(countries.peak?.label || "--", 18));
        setText("geoCountValue", formatNumber(countries.totalCount));

        setText(
            "hoursBadge",
            hours.peak ? `${formatHourBand(hours.peak.hour)} • ${formatNumber(hours.peak.count)}` : "Ожидание событий"
        );
        setText("hoursPeakValue", hours.peak ? formatHourBand(hours.peak.hour) : "--");
        setText("hoursRangeValue", formatNumber(hours.activeHours));

        const channelShare = (channels.peak && attempts.length > 0)
            ? Math.round((channels.peak.count / attempts.length) * 100)
            : 0;
        setText(
            "channelsBadge",
            channels.peak ? `${compactLabel(channels.peak.label, 16)} • ${channelShare}%` : "Ожидание событий"
        );
        setText("channelsTopValue", compactLabel(channels.peak?.label || "--", 18));
        setText("channelsCountValue", formatNumber(channels.totalCount));

        setText(
            "contextsBadge",
            contexts.peak ? `${compactLabel(contexts.peak.label, 16)} • ${formatNumber(contexts.peak.count)}` : "Ожидание событий"
        );
        setText("contextsTopValue", compactLabel(contexts.peak?.label || "--", 18));
        setText("contextsCountValue", formatNumber(contexts.totalCount));

        renderTimelineChart(timeline);
        renderDaysChart(days);
        renderGeoChart(countries);
        renderHoursChart(hours);
        renderChannelsChart(channels);
        renderContextsChart(contexts);
    };

    const loadBlockedIps = async () => {
        latestBlockedIps = await fetchPayload("/api/blocked-ips", []);
        renderAnalytics();
    };

    const loadAnalytics = async () => {
        const [stats, attempts, blockedIps] = await Promise.all([
            fetchPayload("/api/stats", {}),
            fetchPayload("/api/attempts?limit=120", []),
            fetchPayload("/api/blocked-ips", []),
        ]);

        latestStats = stats || {};
        latestAttempts = normalizeAttempts(attempts || []);
        latestBlockedIps = Array.isArray(blockedIps) ? blockedIps : [];
        renderAnalytics();
    };

    const requestStatsUpdate = () => {
        if (ws && ws.readyState === WebSocket.OPEN) {
            ws.send("get_stats");
        }
    };

    const handleWebSocketMessage = (message) => {
        if (!message || !message.type) {
            return;
        }

        if (message.type === "init") {
            latestStats = message.data?.stats || latestStats;
            latestAttempts = normalizeAttempts([
                ...(message.data?.recent_attempts || []),
                ...latestAttempts,
            ]);
            renderAnalytics();
            return;
        }

        if ((message.type === "login_attempt" || message.type === "security_event") && message.data) {
            const changed = mergeAttempt(message.data);
            if (changed) {
                renderAnalytics();
                requestStatsUpdate();
            }
            return;
        }

        if (message.type === "ip_blocked") {
            loadBlockedIps();
            return;
        }

        if (message.type === "stats_update" && message.data) {
            latestStats = message.data;
            renderAnalytics();
        }
    };

    const connectWebSocket = () => {
        if (ws) {
            ws.close();
        }

        ws = new WebSocket(wsUrl);

        ws.onopen = () => {
            isSocketConnected = true;
            if (reconnectTimer) {
                clearTimeout(reconnectTimer);
                reconnectTimer = null;
            }
            requestStatsUpdate();
            renderAnalytics();
        };

        ws.onmessage = (event) => {
            try {
                handleWebSocketMessage(JSON.parse(event.data));
            } catch (error) {
                console.error("Ошибка парсинга WebSocket analytics:", error);
            }
        };

        ws.onerror = (error) => {
            console.error("Ошибка WebSocket analytics:", error);
        };

        ws.onclose = () => {
            isSocketConnected = false;
            renderAnalytics();
            if (reconnectTimer) {
                clearTimeout(reconnectTimer);
            }
            reconnectTimer = setTimeout(connectWebSocket, 5000);
        };
    };

    window.addEventListener("load", () => {
        loadAnalytics();
        connectWebSocket();
        window.setInterval(loadAnalytics, 30000);
    });
})();
