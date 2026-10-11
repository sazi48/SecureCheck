
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import "../App.css";

type ScanRecord = {
    id: number;
    domain: string;
    created_at: string;
    result?: {
        security_score?: {
        score?: number | null;
        grade?: string;
        };
    };
};

const API_URL = "http://127.0.0.1:8000";

function formatDate(value: string): string {
    const date = new Date(value);

    if (Number.isNaN(date.getTime())) {
        return value;
    }

    return new Intl.DateTimeFormat("ru-RU", {
        dateStyle: "medium",
        timeStyle: "short",
    }).format(date);
}

function gradeLabel(grade?: string): string {
    const labels: Record<string, string> = {
        excellent: "Отлично",
        good: "Хорошо",
        fair: "Удовлетворительно",
        poor: "Плохо",
        unknown: "Нет оценки",
    };

    return labels[grade ?? "unknown"] ?? "Нет оценки";
}

export default function HistoryPage() {
    const [scans, setScans] = useState<ScanRecord[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState("");

    useEffect(() => {
        const controller = new AbortController();

        async function loadHistory() {
        try {
            setLoading(true);
            setError("");

            
            const token = localStorage.getItem("securecheck_access_token");

            if (!token) {
                throw new Error("Для просмотра истории необходимо войти в аккаунт.");
            }

            const response = await fetch(`${API_URL}/api/scans`, {
                signal: controller.signal,
                headers: {
                    Authorization: `Bearer ${token}`,
                },
            });


            if (!response.ok) {
            throw new Error(`Ошибка сервера: ${response.status}`);
            }

            const data: unknown = await response.json();

            if (!Array.isArray(data)) {
            throw new Error("Сервер вернул неверный формат истории.");
            }

            setScans(data as ScanRecord[]);
        } catch (err) {
            if (controller.signal.aborted) return;

            setError(
            err instanceof Error
                ? err.message
                : "Не удалось загрузить историю сканирований.",
            );
        } finally {
            if (!controller.signal.aborted) {
            setLoading(false);
            }
        }
        }

        void loadHistory();

        return () => controller.abort();
    }, []);

    return (
        <main className="history-page">
        <div className="history-heading">
            <div>
            <div className="section-eyebrow">SECURECHECK / HISTORY</div>
            <h1>История сканирований</h1>
            <p className="history-description">
                Ранее выполненные проверки безопасности доменов.
            </p>
            </div>

            <Link className="history-back-link" to="/">
            ← На главную
            </Link>
        </div>

        {loading && (
            <div className="history-state">
            Загружаем историю сканирований…
            </div>
        )}

        {!loading && error && (
            <div className="history-error" role="alert">
            <p>{error}</p>
            <button
                className="history-retry"
                onClick={() => window.location.reload()}
            >
                Попробовать снова
            </button>
            </div>
        )}

        {!loading && !error && scans.length === 0 && (
            <div className="history-state">
            <h2>Пока нет сканирований</h2>
            <p>Выполни первую проверку на главной странице.</p>
            <Link className="history-back-link" to="/">
                Проверить домен →
            </Link>
            </div>
        )}

        {!loading && !error && scans.length > 0 && (
            <div className="history-table-wrapper">
            <table className="history-table">
                <thead>
                <tr>
                    <th>Домен</th>
                    <th>Дата</th>
                    <th>Оценка</th>
                    <th>Статус</th>
                    <th>Отчёт</th>
                </tr>
                </thead>

                <tbody>
                {scans.map((scan) => {
                    const score = scan.result?.security_score?.score;
                    const grade = scan.result?.security_score?.grade;

                    return (
                    <tr key={scan.id}>
                        <td className="history-domain">{scan.domain}</td>
                        <td>{formatDate(scan.created_at)}</td>
                        <td>
                        {typeof score === "number"
                            ? `${score}/100`
                            : "—"}
                        </td>
                        <td>
                        <span className="history-grade">
                            {gradeLabel(grade)}
                        </span>
                        </td>
                        <td>
                        <Link
                            className="history-open-link"
                            to={`/report/${scan.id}`}
                        >
                            Открыть →
                        </Link>
                        </td>
                    </tr>
                    );
                })}
                </tbody>
            </table>
            </div>
        )}
        </main>
    );
}
