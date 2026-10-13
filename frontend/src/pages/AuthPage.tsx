
import { useEffect, useState, type FormEvent } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import "../App.css";

const API_URL = "http://127.0.0.1:8000";
const CONSENT_POLICY_VERSION = "2026-10-12-v1";
const EMAIL_DRAFT_KEY = "securecheck_registration_email";

type AuthMode = "login" | "register";

type AuthResponse = {
    access_token?: string;
    token_type?: string;
    detail?: string | { msg?: string }[];
};

const passwordRules = [
    {
        label: "Не менее 12 символов",
        test: (value: string) => value.length >= 12,
    },
    {
        label: "Строчные и заглавные буквы",
        test: (value: string) =>
            /[a-zа-яё]/.test(value) && /[A-ZА-ЯЁ]/.test(value),
    },
    {
        label: "Хотя бы одна цифра",
        test: (value: string) => /\d/.test(value),
    },
    {
        label: "Специальный символ",
        test: (value: string) => /[^a-zA-Zа-яА-ЯёЁ0-9]/.test(value),
    },
];

function getPasswordStrength(password: string) {
    if (!password) {
        return { score: 0, label: "Введите пароль", level: "empty" };
    }

    const passed = passwordRules.filter((rule) =>
        rule.test(password)
    ).length;

    if (password.length < 8) {
        return { score: 1, label: "Очень слабый", level: "weak" };
    }

    if (passed <= 1) {
        return { score: 2, label: "Слабый", level: "weak" };
    }

    if (passed === 2) {
        return { score: 3, label: "Средний", level: "medium" };
    }

    if (passed === 3) {
        return { score: 4, label: "Хороший", level: "good" };
    }

    return { score: 5, label: "Сильный", level: "strong" };
}

export default function AuthPage() {
    const navigate = useNavigate();
    const location = useLocation();

    const [mode, setMode] = useState<AuthMode>(
        location.pathname === "/login" ? "login" : "register"
    );

    const [email, setEmail] = useState(() => {
        try {
            return sessionStorage.getItem(EMAIL_DRAFT_KEY) ?? "";
        } catch {
            return "";
        }
    });

    const [password, setPassword] = useState("");
    const [consent, setConsent] = useState(false);
    const [consentOpen, setConsentOpen] = useState(false);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState("");
    const [success, setSuccess] = useState("");

    const passwordStrength = getPasswordStrength(password);
    const passwordMeetsRequirements =
        passwordRules.every((rule) => rule.test(password)) &&
        password.length <= 128;

    useEffect(() => {
        try {
            if (email.trim()) {
                sessionStorage.setItem(EMAIL_DRAFT_KEY, email);
            } else {
                sessionStorage.removeItem(EMAIL_DRAFT_KEY);
            }
        } catch {
            // Если хранилище недоступно, форма продолжит работать.
        }
    }, [email]);

    async function submitAuth(acceptedConsent = false) {
        setError("");
        setSuccess("");
        setLoading(true);

        try {
            const endpoint =
                mode === "register"
                    ? "/api/auth/register"
                    : "/api/auth/login";

            const response = await fetch(`${API_URL}${endpoint}`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                },
                body: JSON.stringify({
                    email: email.trim(),
                    password,
                    ...(mode === "register" && {
                        consent: acceptedConsent,
                        consent_version: CONSENT_POLICY_VERSION,
                    }),
                }),
            });

            const data: AuthResponse = await response.json();

            if (!response.ok) {
                const detail = Array.isArray(data.detail)
                    ? data.detail.map((item) => item.msg).filter(Boolean).join(" ")
                    : data.detail;

                throw new Error(
                    detail || `Ошибка сервера: ${response.status}`
                );
            }

            if (mode === "register") {
                setConsentOpen(false);
                setConsent(false);
                setSuccess(
                    "Аккаунт создан. Теперь войдите, используя свои данные."
                );
                setMode("login");
                setPassword("");
                return;
            }

            if (!data.access_token) {
                throw new Error("Сервер не вернул токен авторизации.");
            }

            localStorage.setItem(
                "securecheck_access_token",
                data.access_token
            );

            window.dispatchEvent(new Event("securecheck-auth-changed"));
            navigate("/");
            navigate("/");
        } catch (err) {
            setError(
                err instanceof Error
                    ? err.message
                    : "Не удалось связаться с сервером."
            );
        } finally {
            setLoading(false);
        }
    }

    function handleSubmit(event: FormEvent<HTMLFormElement>) {
        event.preventDefault();
        setError("");
        setSuccess("");

        if (mode === "register") {
            if (!passwordMeetsRequirements) {
                setError("Проверьте требования к паролю.");
                return;
            }

            setConsent(false);
            setConsentOpen(true);
            return;
        }

        void submitAuth();
    }

    function confirmConsent() {
        if (!consent || loading) return;
        void submitAuth(true);
    }

    function closeConsent() {
        if (loading) return;
        setConsentOpen(false);
        setConsent(false);
    }

    return (
        <main className="auth-page">
            <section className="auth-card">
                <Link className="brand auth-brand" to="/">
                    <span>
                        Secure<span className="brand-light">Check</span>
                    </span>
                </Link>

                <h1>
                    {mode === "register"
                        ? "Создать аккаунт"
                        : "Войти в SecureCheck"}
                </h1>

                <p className="auth-description">
                    {mode === "register"
                        ? "Создайте аккаунт, чтобы пользоваться проверками безопасности."
                        : "Войдите, чтобы продолжить работу со своими проверками."}
                </p>

                <form onSubmit={handleSubmit}>
                    <label className="auth-label" htmlFor="auth-email">
                        Электронная почта
                    </label>
                    <input
                        id="auth-email"
                        type="email"
                        autoComplete="email"
                        required
                        maxLength={254}
                        value={email}
                        onChange={(event) => setEmail(event.target.value)}
                        placeholder="you@example.com"
                    />

                    <label className="auth-label" htmlFor="auth-password">
                        Пароль
                    </label>
                    <input
                        id="auth-password"
                        type="password"
                        autoComplete={
                            mode === "register"
                                ? "new-password"
                                : "current-password"
                        }
                        required
                        minLength={mode === "register" ? 12 : 1}
                        maxLength={128}
                        value={password}
                        onChange={(event) => setPassword(event.target.value)}
                        placeholder={
                            mode === "register"
                                ? "Придумайте надёжный пароль"
                                : "Ваш пароль"
                        }
                        aria-describedby={
                            mode === "register" ? "password-help" : undefined
                        }
                    />

                    {mode === "register" && (
                        <div className="password-security" id="password-help">
                            <div className="password-security-heading">
                                <span>Надёжность пароля</span>
                                <span
                                    className={`password-strength-label ${passwordStrength.level}`}
                                >
                                    {passwordStrength.label}
                                </span>
                            </div>

                            <div
                                className={`password-strength-meter ${passwordStrength.level}`}
                                role="progressbar"
                                aria-label="Надёжность пароля"
                                aria-valuemin={0}
                                aria-valuemax={5}
                                aria-valuenow={passwordStrength.score}
                            >
                                {[1, 2, 3, 4, 5].map((step) => (
                                    <span
                                        key={step}
                                        className={
                                            step <= passwordStrength.score
                                                ? "filled"
                                                : ""
                                        }
                                    />
                                ))}
                            </div>

                            <p className="password-security-caption">
                                Для регистрации выполните все требования:
                            </p>

                            <ul className="password-rules">
                                {passwordRules.map((rule) => {
                                    const passed = rule.test(password);

                                    return (
                                        <li
                                            key={rule.label}
                                            className={passed ? "passed" : ""}
                                        >
                                            <span
                                                className="password-rule-icon"
                                                aria-hidden="true"
                                            >
                                                {passed ? "✓" : "○"}
                                            </span>
                                            {rule.label}
                                        </li>
                                    );
                                })}
                            </ul>
                        </div>
                    )}

                    {error && (
                        <p className="auth-error" role="alert">
                            {error}
                        </p>
                    )}

                    {success && (
                        <p className="auth-success" role="status">
                            {success}
                        </p>
                    )}

                    <button
                        className="auth-submit"
                        type="submit"
                        disabled={loading}
                    >
                        {loading
                            ? "Подождите..."
                            : mode === "register"
                                ? "Зарегистрироваться"
                                : "Войти"}
                    </button>
                </form>

                <p className="auth-switch">
                    {mode === "register"
                        ? "Уже есть аккаунт?"
                        : "Ещё нет аккаунта?"}{" "}
                    <button
                        type="button"
                        onClick={() => {
                            setMode(
                                mode === "register" ? "login" : "register"
                            );
                            setError("");
                            setSuccess("");
                            setPassword("");
                            setConsent(false);
                            setConsentOpen(false);
                        }}
                    >
                        {mode === "register"
                            ? "Войти"
                            : "Зарегистрироваться"}
                    </button>
                </p>

                <Link className="auth-back" to="/">
                    ← Вернуться на главную
                </Link>
            </section>

            {consentOpen && mode === "register" && (
                <div
                    className="consent-overlay"
                    onMouseDown={(event) => {
                        if (event.target === event.currentTarget) {
                            closeConsent();
                        }
                    }}
                >
                    <section
                        className="consent-modal"
                        role="dialog"
                        aria-modal="true"
                        aria-labelledby="consent-title"
                        aria-describedby="consent-description"
                    >
                        <button
                            className="consent-close"
                            type="button"
                            onClick={closeConsent}
                            disabled={loading}
                            aria-label="Закрыть окно"
                        >
                            ×
                        </button>

                        <div className="consent-icon" aria-hidden="true">
                            ✓
                        </div>

                        <h2 id="consent-title">Перед регистрацией</h2>

                        <p
                            id="consent-description"
                            className="consent-description"
                        >
                            Ознакомьтесь с информацией об обработке
                            персональных данных и подтвердите своё согласие.
                        </p>

                        <Link
                            className="consent-policy-link"
                            to="/privacy"
                            onClick={() => setConsentOpen(false)}
                        >
                            <span className="consent-policy-icon">▤</span>
                            <span className="consent-policy-text">
                                <strong>Политика конфиденциальности</strong>
                                <span>Цели и условия обработки данных</span>
                            </span>
                            <span aria-hidden="true">↗</span>
                        </Link>

                        <label className="consent-checkbox">
                            <input
                                type="checkbox"
                                checked={consent}
                                onChange={(event) =>
                                    setConsent(event.target.checked)
                                }
                            />
                            <span>
                                Я согласен(на) на обработку персональных
                                данных согласно{" "}
                                <Link
                                    to="/privacy"
                                    onClick={() => setConsentOpen(false)}
                                >
                                    политике конфиденциальности
                                </Link>.
                            </span>
                        </label>

                        <button
                            className="consent-confirm"
                            type="button"
                            disabled={!consent || loading}
                            onClick={confirmConsent}
                        >
                            {loading
                                ? "Создаём аккаунт..."
                                : "Подтвердить и продолжить"}
                        </button>

                        <button
                            className="consent-cancel"
                            type="button"
                            onClick={closeConsent}
                            disabled={loading}
                        >
                            Отмена
                        </button>
                    </section>
                </div>
            )}
        </main>
    );
}
