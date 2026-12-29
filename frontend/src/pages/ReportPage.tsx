
import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import "../App.css";

type Finding = {
    check: string;
    message: string;
    severity: string;
    recommendation: string;
};

type SecurityScore = {
    score: number | null;
    grade: string;
    findings: Finding[];
    disclaimer?: string;
};

type SecurityHeaderAssessment = {
    name: string;
    status: string;
    message: string;
    present: boolean;
    description: string;
};

type ScanReport = {
    id: number;
    domain: string;
    created_at: string;
    result: {
        dns?: {
            a?: string[] | null;
            aaaa?: string[] | null;
            mx?: string[] | null;
            txt?: string[] | null;
        };
        spf?: {
            found?: boolean | null;
            record?: string | null;
        };
        dmarc?: {
            found?: boolean | null;
            record?: string | null;
        };
        https?: {
            available?: boolean | null;
            final_url?: string | null;
            status_code?: number | null;
        };
        tls?: {
            valid?: boolean | null;
            error?: string | null;
            expired?: boolean | null;
            issuer?: unknown;
            not_after?: string | null;
            days_until_expiration?: number | null;
        };
        security_score?: SecurityScore;
        security_headers?: {
            assessment?: Record<string, SecurityHeaderAssessment>;
            status_code?: number | null;
        };
    };
};

function formatGrade(grade?: string): string {
    switch (grade) {
        case "excellent":
            return "Отлично";
        case "good":
            return "Хорошо";
        case "fair":
            return "Удовлетворительно";
        case "poor":
            return "Требует внимания";
        case "unknown":
            return "Недостаточно данных";
        default:
            return "Нет оценки";
    }
}

function formatDate(value: string): string {
    const date = new Date(value);

    return Number.isNaN(date.getTime())
        ? value
        : date.toLocaleString("ru-RU", {
              day: "2-digit",
              month: "2-digit",
              year: "numeric",
              hour: "2-digit",
              minute: "2-digit",
              second: "2-digit",
          });
}

function formatSeverity(severity: string): string {
    switch (severity.toLowerCase()) {
        case "high":
            return "Высокая важность";
        case "medium":
            return "Средняя важность";
        case "low":
            return "Низкая важность";
        case "info":
            return "Информация";
        default:
            return severity;
    }
}

function ResultCard({
    title,
    status,
    description,
}: {
    title: string;
    status: "good" | "warning" | "bad" | "neutral";
    description: string;
}) {
    const statusLabel = {
        good: "В порядке",
        warning: "Проверить",
        bad: "Проблема",
        neutral: "Нет данных",
    }[status];

    return (
        <article className={`report-result-card status-${status}`}>
            <div className="report-result-card-heading">
                <h3>{title}</h3>
                <span>{statusLabel}</span>
            </div>
            <p>{description}</p>
        </article>
    );
}

export default function ReportPage() {
    const { id } = useParams<{ id: string }>();

    const [report, setReport] = useState<ScanReport | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState("");


    useEffect(() => {
        const controller = new AbortController();

        async function loadReport() {
            if (!id || !/^\d+$/.test(id)) {
                setError("Некорректный номер отчёта.");
                setLoading(false);
                return;
            }

            try {
                setLoading(true);
                setError("");
                setReport(null);




                const response = await fetch(
                    `/api/scans/${id}`,
                    {
                        signal: controller.signal,
                    },
                );


                if (response.status === 404) {
                    throw new Error("Отчёт не найден.");
                }

                if (!response.ok) {
                    throw new Error(`Ошибка сервера: ${response.status}`);
                }

                const data = (await response.json()) as ScanReport;

                if (!data || !data.result) {
                    throw new Error("Сервер вернул некорректный отчёт.");
                }

                setReport(data);
            } catch (err) {
                if (err instanceof Error && err.name === "AbortError") {
                    return;
                }

                setError(
                    err instanceof Error
                        ? err.message
                        : "Не удалось загрузить отчёт.",
                );
            } finally {
                if (!controller.signal.aborted) {
                    setLoading(false);
                }
            }
        }

        void loadReport();

        return () => controller.abort();
    }, [id]);


    const result = report?.result;
    const securityScore = result?.security_score;
    const findings = securityScore?.findings ?? [];

    const headerAssessments = result?.security_headers?.assessment
        ? Object.values(result.security_headers.assessment)
        : [];

    const dnsDescription = result?.dns && Object.values(result.dns).some(value => value === null)
        ? 'Часть DNS-запросов завершилась без ответа.'
        : result?.dns
        ? `A: ${
              result.dns.a?.length
                  ? result.dns.a.join(", ")
                  : "нет записей"
          }; AAAA: ${
              result.dns.aaaa?.length
                  ? result.dns.aaaa.join(", ")
                  : "нет записей"
          }; MX: ${result.dns.mx?.length ?? 0} записей`
        : "Результаты DNS-проверки отсутствуют.";

    return (
        <main className="history-page report-page">
            <header className="report-page-header">
                <div className="report-page-heading">
                    <p className="section-eyebrow">SECURECHECK / ОТЧЁТ</p>
                    <h1>Отчёт о безопасности</h1>
                    <p className="history-description">
                        Результаты проверки домена и рекомендации по улучшению
                        безопасности.
                    </p>
                </div>

                <Link to="/history" className="history-back-link">
                    ← К истории сканирований
                </Link>
            </header>

            {loading && (
                <div className="history-state" role="status">
                    Загружаем отчёт...
                </div>
            )}

            {!loading && error && (
                <div className="history-state history-error" role="alert">
                    <h2>Не удалось открыть отчёт</h2>
                    <p>{error}</p>
                    <button
                        className="history-retry"
                        onClick={() => window.location.reload()}
                    >
                        Попробовать снова
                    </button>
                </div>
            )}

            {!loading && !error && report && (
                <>
                    <section className="report-summary">
                        <div className="report-summary-top">
                            <div>
                                <p className="section-eyebrow">
                                    ПРОВЕРЕННЫЙ ДОМЕН
                                </p>
                                <h2 className="report-domain">
                                    {report.domain}
                                </h2>

                                <p className="report-meta">
                                    Дата проверки: {formatDate(report.created_at)}
                                </p>

                                <p className="report-meta">
                                    Номер отчёта: <strong>#{report.id}</strong>
                                </p>
                            </div>

                            <div className="report-score-number">
                                {typeof securityScore?.score === "number"
                                    ? `${securityScore.score}/100`
                                    : "—"}
                            </div>
                        </div>

                        <div className="report-score">
                            <div>
                                <span className="report-score-label">
                                    Оценка безопасности
                                </span>
                                <p className="report-grade">
                                    {formatGrade(securityScore?.grade)}
                                </p>
                            </div>

                            {typeof securityScore?.score === "number" && (
                                <div
                                    className="report-score-track"
                                    role="progressbar"
                                    aria-label="Оценка безопасности"
                                    aria-valuemin={0}
                                    aria-valuemax={100}
                                    aria-valuenow={securityScore.score}
                                >
                                    <div
                                        className="report-score-fill"
                                        style={{
                                            width: `${Math.max(
                                                0,
                                                Math.min(
                                                    100,
                                                    securityScore.score,
                                                ),
                                            )}%`,
                                        }}
                                    />
                                </div>
                            )}
                        </div>

                        {securityScore?.disclaimer && (
                            <p className="report-disclaimer">
                                {securityScore.disclaimer}
                            </p>
                        )}
                    </section>

                    <section className="report-section">
                        <div className="report-section-heading">
                            <div>
                                <p className="section-eyebrow">
                                    01 / ИНФРАСТРУКТУРА
                                </p>
                                <h2 className="report-section-title">
                                    Общая проверка
                                </h2>
                            </div>
                            <span className="report-section-count">
                                5 проверок
                            </span>
                        </div>

                        <div className="report-results-grid">
                            <ResultCard
                                title="DNS"
                                status={
                                    result?.dns?.a?.length
                                        ? "good"
                                        : result?.dns
                                          ? "warning"
                                          : "neutral"
                                }
                                description={dnsDescription}
                            />

                            <ResultCard
                                title="SPF"
                                status={
                                    result?.spf?.found === true
                                        ? "good"
                                        : result?.spf?.found === false
                                          ? "warning"
                                          : "neutral"
                                }
                                description={
                                    result?.spf?.record ??
                                    (result?.spf?.found === false
                                        ? "SPF-запись не найдена."
                                        : "Данные SPF недоступны.")
                                }
                            />

                            <ResultCard
                                title="DMARC"
                                status={
                                    result?.dmarc?.found === true
                                        ? "good"
                                        : result?.dmarc?.found === false
                                          ? "warning"
                                          : "neutral"
                                }
                                description={
                                    result?.dmarc?.record ??
                                    (result?.dmarc?.found === false
                                        ? "DMARC-запись не найдена."
                                        : "Данные DMARC недоступны.")
                                }
                            />

                            <ResultCard
                                title="HTTPS"
                                status={
                                    result?.https?.available === true
                                        ? "good"
                                        : result?.https?.available === false
                                          ? "bad"
                                          : "neutral"
                                }
                                description={
                                    result?.https?.available === true
                                        ? `HTTPS доступен. HTTP-статус: ${
                                              result.https.status_code ??
                                              "неизвестен"
                                          }.`
                                        : result?.https?.available === false
                                          ? "Не удалось подтвердить доступность HTTPS."
                                          : "Данные HTTPS недоступны."
                                }
                            />

                            <ResultCard
                                title="TLS"
                                status={
                                    result?.tls?.valid === true &&
                                    result.tls.expired === false
                                        ? "good"
                                        : result?.tls?.valid === false ||
                                            result?.tls?.expired === true
                                          ? "bad"
                                          : "neutral"
                                }
                                description={
                                    result?.tls?.valid === true &&
                                    result.tls.expired === false
                                        ? `Сертификат действителен. До истечения: ${
                                              result.tls.days_until_expiration ??
                                              "неизвестно"
                                          } дн.`
                                        : result?.tls?.valid === false ||
                                            result?.tls?.expired === true
                                          ? "Сертификат недействителен или истёк."
                                          : result?.tls?.error === "untrusted_issuer"
                                            ? "Не удалось подтвердить издателя сертификата."
                                            : "Данные о TLS-сертификате недоступны."
                                }
                            />
                        </div>
                    </section>

                    <section className="report-section">
                        <div className="report-section-heading">
                            <div>
                                <p className="section-eyebrow">02 / HTTP</p>
                                <h2 className="report-section-title">
                                    HTTP-заголовки безопасности
                                </h2>
                            </div>
                            <span className="report-section-count">
                                {headerAssessments.length} заголовков
                            </span>
                        </div>

                        <div className="report-header-list">
                            {headerAssessments.length > 0 ? (
                                headerAssessments.map((header) => {
                                    const status =
                                        header.status === "present"
                                            ? "good"
                                            : header.status === "missing"
                                              ? "warning"
                                              : header.status === "report_only"
                                                ? "neutral"
                                                : "neutral";

                                    const statusLabel =
                                        header.status === "present"
                                            ? "Обнаружен"
                                            : header.status === "missing"
                                              ? "Не обнаружен"
                                              : header.status === "report_only"
                                                ? "Только мониторинг"
                                                : "Нет данных";

                                    return (
                                        <article
                                            className={`report-header-item status-${status}`}
                                            key={header.name}
                                        >
                                            <div className="report-header-item-heading">
                                                <h3>{header.name}</h3>
                                                <span>{statusLabel}</span>
                                            </div>

                                            <p>{header.description}</p>
                                            <p className="report-header-message">
                                                {header.message}
                                            </p>
                                        </article>
                                    );
                                })
                            ) : (
                                <p className="report-empty">
                                    Данные о HTTP-заголовках отсутствуют или
                                    проверка не была выполнена.
                                </p>
                            )}
                        </div>
                    </section>

                    <section className="report-section">
                        <div className="report-section-heading">
                            <div>
                                <p className="section-eyebrow">
                                    03 / РЕКОМЕНДАЦИИ
                                </p>
                                <h2 className="report-section-title">
                                    Рекомендации по безопасности
                                </h2>
                            </div>
                            <span className="report-section-count">
                                {findings.length} пунктов
                            </span>
                        </div>

                        {findings.length > 0 ? (
                            <div className="report-findings">
                                {findings.map((finding, index) => (
                                    <article
                                        className="report-finding"
                                        key={`${finding.check}-${index}`}
                                    >
                                        <div className="report-finding-heading">
                                            <h3>
                                                {finding.check.replaceAll(
                                                    "_",
                                                    " ",
                                                )}
                                            </h3>
                                            <span
                                                className={`severity-${finding.severity.toLowerCase()}`}
                                            >
                                                {formatSeverity(
                                                    finding.severity,
                                                )}
                                            </span>
                                        </div>

                                        <p>{finding.message}</p>

                                        <p className="report-recommendation">
                                            <strong>Что делать:</strong>{" "}
                                            {finding.recommendation ||
                                                "Дополнительная рекомендация отсутствует."}
                                        </p>
                                    </article>
                                ))}
                            </div>
                        ) : (
                            <div className="report-empty">
                                Для этого отчёта рекомендации отсутствуют.
                            </div>
                        )}
                    </section>
                </>
            )}
        </main>
    );
}
