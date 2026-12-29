
import { useEffect, useState, type FormEvent } from "react";
import "./App.css";
import { Link, Route, Routes } from "react-router-dom";
import HistoryPage from "./pages/HistoryPage";
import ReportPage from "./pages/ReportPage";
import AuthPage from "./pages/AuthPage";
import PrivacyPage from "./pages/PrivacyPage";
import { hostname, scanDns } from "./onlineDns";

const standalone = import.meta.env.MODE === 'desktop';
const windowHost = (window as Window & { chrome?: { webview?: EventTarget & {
  postMessage: (message: string) => void;
} } }).chrome?.webview;
const online = import.meta.env.MODE === 'portfolio';
const apiUrl = import.meta.env.VITE_SCAN_API_URL;
const dnsOnly = online && !apiUrl;
const downloadUrl = 'https://github.com/sazi48/SecureCheck/releases/latest/download/SecureCheck.exe';

type Language = "ru" | "en";

type Finding = {
  deduction?: number;
  check: string;
  message: string;
  severity: string;
  recommendation: string;
};

type SecurityScore = {
  score?: number | null;
  grade?: string;
  findings?: Finding[];
  recommendations?: string[];
  disclaimer?: string;
};

type SecurityHeader = {
  name?: string;
  present?: boolean;
  status?: string;
  message?: string;
  description?: string;
};

type ScanResult = {
  id?: number;
  domain?: string;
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
    days_until_expiration?: number | null;
    not_after?: string | null;
  };
  security_headers?: {
    available?: boolean;
    status_code?: number | null;
    assessment?: Record<string, SecurityHeader>;
  };
  security_score?: SecurityScore;
};

const translations = {
  ru: {
    navFeatures: "Возможности",
    navHow: "Как это работает",
    navHistory: "История проверок",
    badge: "АНАЛИЗ БЕЗОПАСНОСТИ ДОМЕНОВ",
    titleStart: "Ваша безопасность.",
    titleEnd: "Под вашим контролем.",
    subtitle:
      "Проверяйте домены, находите слабые места и получайте понятные рекомендации по улучшению безопасности.",
    placeholder: "Домен или ссылка на сайт",
    scan: "Проверить домен",
    scanning: "Проверяем...",
    privacy: "Проверка публичных технических параметров домена",
    score: "Оценка безопасности",
    report: "Результат сканирования",
    headers: "HTTP-заголовки безопасности",
    dns: "DNS",
    spf: "SPF",
    dmarc: "DMARC",
    https: "HTTPS",
    tls: "TLS-сертификат",
    available: "Проверено",
    unavailable: "Нет данных",
    present: "Обнаружен",
    missing: "Не обнаружен",
    reportOnly: "Только отчётность",
    recommendations: "Рекомендации",
    empty: "Введите домен, чтобы начать проверку.",
    error:
      "Проверка прервалась. Проверьте подключение к интернету и повторите попытку.",
    footer: "SecureCheck — видимость рисков. Контроль безопасности.",
    featuresTitle: "Важные проверки. В одном месте.",
    feature1: "Проверка DNS",
    feature1Text:
      "Проверяем доступные DNS-записи и почтовые политики домена.",
    feature2: "HTTPS и TLS",
    feature2Text:
      "Анализируем доступность HTTPS и состояние TLS-сертификата.",
    feature3: "HTTP-заголовки",
    feature3Text:
      "Ищем настройки, которые помогают защитить посетителей сайта.",
    howTitle: "Без лишней сложности",
    step1: "Введите домен",
    step2: "Запустите анализ",
    step3: "Изучите результат",
    grade: "Статус",
    records: "зап.",
    noRecords: "Записи не найдены",
    noData: "Нет данных",
    found: "Найдена",
    notFound: "Не найдена",
    valid: "Действителен",
    invalid: "Недействителен",
    expired: "Истёк",
    daysLeft: "дн. до истечения",
    httpStatus: "HTTP-статус",
    ip: "IPv4-адреса",
    ipv6: "IPv6-адреса",
    mx: "Почтовые серверы",
    txt: "TXT-записи",
    policy: "Политика DMARC",
    finalUrl: "Конечный URL",
    certificateUntil: "Сертификат действителен до",
    details: "Подробнее",
    hideDetails: "Скрыть подробности",
    whatToDo: "Что делать:",
    priorityHigh: "Высокая важность",
    priorityMedium: "Средняя важность",
    priorityLow: "Низкая важность",
    reportLink: "Открыть подробный отчёт",
    disclaimer: "Предварительная оценка. Она не является гарантией безопасности сайта.",
    gradeExcellent: "Отлично",
    gradeGood: "Хорошо",
    gradeFair: "Требует внимания",
    gradePoor: "Низкая оценка",
    gradeUnknown: "Нет оценки",
  },
  en: {
    navFeatures: "Features",
    navHow: "How it works",
    navHistory: "Scan history",
    badge: "DOMAIN SECURITY ANALYSIS",
    titleStart: "Your security.",
    titleEnd: "Under your control.",
    subtitle:
      "Check domains, discover potential weaknesses, and get clear recommendations to improve security.",
    placeholder: "Domain or website URL",
    scan: "Scan domain",
    scanning: "Scanning...",
    privacy: "Checks publicly available technical domain settings",
    score: "Security score",
    report: "Scan results",
    headers: "HTTP security headers",
    dns: "DNS",
    spf: "SPF",
    dmarc: "DMARC",
    https: "HTTPS",
    tls: "TLS certificate",
    available: "Checked",
    unavailable: "No data",
    present: "Detected",
    missing: "Not detected",
    reportOnly: "Report-only",
    recommendations: "Recommendations",
    empty: "Enter a domain to start a scan.",
    error:
      "The scan was interrupted. Check your internet connection and try again.",
    footer: "SecureCheck — visibility into risk. Control over security.",
    featuresTitle: "Essential checks. One place.",
    feature1: "DNS checks",
    feature1Text: "Inspect available DNS records and domain email policies.",
    feature2: "HTTPS and TLS",
    feature2Text: "Check HTTPS availability and TLS certificate status.",
    feature3: "HTTP headers",
    feature3Text: "Inspect settings that help protect website visitors.",
    howTitle: "Security without the complexity",
    step1: "Enter a domain",
    step2: "Run the analysis",
    step3: "Review the results",
    grade: "Status",
    records: "records",
    noRecords: "No records found",
    noData: "No data",
    found: "Found",
    notFound: "Not found",
    valid: "Valid",
    invalid: "Invalid",
    expired: "Expired",
    daysLeft: "days until expiration",
    httpStatus: "HTTP status",
    ip: "IPv4 addresses",
    ipv6: "IPv6 addresses",
    mx: "Mail servers",
    txt: "TXT records",
    policy: "DMARC policy",
    finalUrl: "Final URL",
    certificateUntil: "Certificate expires",
    details: "Details",
    hideDetails: "Hide details",
    whatToDo: "Recommended action:",
    priorityHigh: "High priority",
    priorityMedium: "Medium priority",
    priorityLow: "Low priority",
    reportLink: "Open full report",
    disclaimer: "Preliminary assessment. It is not a guarantee of website security.",
    gradeExcellent: "Excellent",
    gradeGood: "Good",
    gradeFair: "Needs attention",
    gradePoor: "Low score",
    gradeUnknown: "Not rated",
  },
};

function App() {
  const [language, setLanguage] = useState<Language>("ru");
  const [profileMenuOpen, setProfileMenuOpen] = useState(false);
  const [isLoggedIn, setIsLoggedIn] = useState(false);
  const [fullscreen, setFullscreen] = useState(false);
  useEffect(() => {
    if (!standalone || !windowHost) return;
    const update = (event: Event) => setFullscreen((event as MessageEvent).data === "fullscreen");
    const keyboard = (event: KeyboardEvent) => {
      if (event.key === "F11" || (fullscreen && event.key === "Escape")) {
        event.preventDefault();
        windowHost.postMessage("toggle-fullscreen");
      }
    };
    windowHost.addEventListener("message", update);
    window.addEventListener("keydown", keyboard);
    return () => {
      windowHost.removeEventListener("message", update);
      window.removeEventListener("keydown", keyboard);
    };
  }, [fullscreen]);
  useEffect(() => {
    if (online || standalone) return;
    localStorage.removeItem('securecheck_access_token');
    const syncAuthState = () => {
      fetch('/api/auth/session').then(response => response.json())
        .then(data => setIsLoggedIn(data.authenticated === true))
        .catch(() => setIsLoggedIn(false));
    };
    syncAuthState();
    window.addEventListener('securecheck-auth-changed', syncAuthState);
    return () => window.removeEventListener('securecheck-auth-changed', syncAuthState);
  }, []);
  const [languageMenuOpen, setLanguageMenuOpen] = useState(false);
  const [domain, setDomain] = useState("");
  const [fallback, setFallback] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<ScanResult | null>(null);
  const [expandedRecords, setExpandedRecords] = useState<string[]>([]);

  const t = translations[language];

  async function handleScan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (loading) return;
    const normalizedDomain = domain.trim();
    if (!normalizedDomain) return;

    setLoading(true);
    setError("");
    setResult(null);
    setExpandedRecords([]);

    try {
      if (dnsOnly) {
        const name = hostname(normalizedDomain);
        setResult(await scanDns(name));
        setDomain(name);
        requestAnimationFrame(() => document.getElementById('results')?.scrollIntoView());
        return;
      }
      const response = await fetch(online ? apiUrl + '/api/scan' : '/api/scan', {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ domain: normalizedDomain }),
      });


      if (response.status === 401) setIsLoggedIn(false);
      if (!response.ok) {
        const messages: Record<number, string> = {
          400: language === "ru" ? "Укажите домен или ссылку без порта и логина." : "Enter a domain or URL without a port or login.",
          401: language === "ru" ? "Войдите в аккаунт для проверки." : "Sign in to scan a domain.",
          429: language === "ru" ? "Слишком много проверок. Повторите через минуту." : "Too many scans. Try again in a minute.",
          504: language === "ru" ? "Сайт не ответил вовремя. Повторите проверку позже." : "The scan timed out. Try again later.",
        };
        setError(response.status === 422 ? messages[400] : messages[response.status] ?? t.error);
        return;
      }

      const data: ScanResult = await response.json();
      if (standalone && fallback && data.domain && (
        data.spf?.found === null || data.dmarc?.found === null ||
        Object.values(data.dns ?? {}).includes(null)
      )) {
        const backup = await scanDns(data.domain).catch(() => null);
        if (backup) {
          data.dns = {
            a: data.dns?.a ?? backup.dns.a, aaaa: data.dns?.aaaa ?? backup.dns.aaaa,
            txt: data.dns?.txt ?? backup.dns.txt, mx: data.dns?.mx ?? backup.dns.mx,
          };
          if (data.spf?.found === null) data.spf = backup.spf;
          if (data.dmarc?.found === null) data.dmarc = backup.dmarc;
        }
      }
      if (data.domain) setDomain(data.domain);
      setResult(data);
      if (standalone || online) {
        requestAnimationFrame(() => document.getElementById("results")?.scrollIntoView());
      }
    } catch (error) {
      if (dnsOnly && error instanceof Error && error.message === 'dns') {
        setError(language === 'ru' ? 'DNS-сервисы не ответили. Повторите проверку позже.' : 'DNS services did not respond. Try again later.');
      } else if (dnsOnly) {
        setError(language === 'ru' ? 'Введите домен или ссылку на сайт.' : 'Enter a domain or website URL.');
      } else {
        setError(t.error);
      }
    } finally {
      setLoading(false);
    }
  }

  const score = result?.security_score?.score;
  const rawGrade = result?.security_score?.grade ?? "unknown";
  const findings = result?.security_score?.findings ?? [];

  const recommendations = [
    ...findings.map((finding) => ({
      title: finding.check.replaceAll("_", " "),
      message: finding.message,
      recommendation: finding.recommendation,
      severity: finding.severity,
    })),
    ...(result?.security_score?.recommendations ?? []).map(
      (recommendation) => ({
        title: "",
        message: "",
        recommendation,
        severity: "low",
      }),
    ),
  ];

  const gradeLabel =
    rawGrade === "excellent"
      ? t.gradeExcellent
      : rawGrade === "good"
        ? t.gradeGood
        : rawGrade === "fair" || rawGrade === "average"
          ? t.gradeFair
          : rawGrade === "poor"
            ? t.gradePoor
            : t.gradeUnknown;

  const dns = result?.dns;
  const spf = result?.spf;
  const dmarc = result?.dmarc;
  const https = result?.https;
  const tls = result?.tls;
  const issuerError = tls?.error === "untrusted_issuer";

  const hasDnsData =
    !!dns &&
    [dns.a, dns.aaaa, dns.mx, dns.txt].some(
      (records) => Array.isArray(records) && records.length > 0,
    );

  const dnsUnavailable = [dns?.a, dns?.aaaa, dns?.mx, dns?.txt].includes(null);
  const dnsFailure = language === 'ru'
    ? 'DNS-сервер не ответил. Повторите проверку позже.'
    : 'DNS lookup failed. Try again later.';
  const checks = [
    {
      key: "dns",
      label: t.dns,
      status: hasDnsData ? t.available : t.noData,
      good: hasDnsData,
      value: hasDnsData
        ? dnsUnavailable ? (language === "ru" ? "Получена часть DNS-записей" : "Partial DNS results") : language === "ru"
          ? "DNS-записи получены"
          : "DNS records retrieved"
        : dnsUnavailable ? dnsFailure : t.noRecords,
      details: hasDnsData ? (
        <div className="friendly-details">
          <p><strong>{t.ip}:</strong> {dns?.a === null ? t.noData : dns?.a?.length ? dns.a.join(", ") : "—"}</p>
          <p><strong>{t.ipv6}:</strong> {dns?.aaaa === null ? t.noData : dns?.aaaa?.length ? dns.aaaa.join(", ") : "—"}</p>
          <p><strong>{t.mx}:</strong></p>
          {dns?.mx?.length ? (
            <ul>{dns.mx.map((item) => <li key={item}>{item}</li>)}</ul>
          ) : <p>{dns?.mx === null ? t.noData : t.noRecords}</p>}
          <p><strong>{t.txt}:</strong></p>
          {dns?.txt?.length ? (
            <ul>{dns.txt.map((item, index) => <li key={`${index}-${item}`}>{item}</li>)}</ul>
          ) : <p>{dns?.txt === null ? t.noData : t.noRecords}</p>}
        </div>
      ) : null,
    },
    {
      key: "spf",
      label: t.spf,
      status:
        spf?.found === true ? t.found : spf?.found === false ? t.notFound : t.noData,
      good: spf?.found === true,
      value:
        spf?.found === true
          ? spf.record || t.found
          : spf?.found === false
            ? (language === "ru" ? "В TXT-записях домена нет политики SPF." : "No SPF policy in the domain TXT records.")
            : dnsFailure,
      details: spf?.record ? (
        <div className="friendly-details">
          <p><strong>SPF:</strong></p>
          <code className="record-value">{spf.record}</code>
        </div>
      ) : null,
    },
    {
      key: "dmarc",
      label: t.dmarc,
      status:
        dmarc?.found === true
          ? t.found
          : dmarc?.found === false
            ? t.notFound
            : t.noData,
      good: dmarc?.found === true,
      value: dmarc?.found === true ? dmarc.record : dmarc?.found === false
        ? (language === 'ru' ? 'На поддомене _dmarc нет политики DMARC.' : 'No DMARC policy at _dmarc.')
        : dnsFailure,
      details: dmarc?.record ? (
        <div className="friendly-details">
          <p><strong>{t.policy}:</strong> {dmarc.record.match(/(?:^|;\s*)p=([^;]+)/i)?.[1] ?? t.noData}</p>
          <p><strong>DMARC:</strong></p>
          <code className="record-value">{dmarc.record}</code>
        </div>
      ) : null,
    },
    {
      key: "https",
      label: t.https,
      status:
        https?.available === true
          ? t.available
          : https?.available === false
            ? t.notFound
            : t.noData,
      good: https?.available === true,
      value:
        https?.available === true
          ? language === "ru" ? "HTTPS доступен" : "HTTPS is available"
          : https?.available === false
            ? language === "ru" ? "HTTPS недоступен" : "HTTPS is unavailable"
            : t.noData,
      details: https ? (
        <div className="friendly-details">
          <p><strong>{t.httpStatus}:</strong> {https.status_code ?? t.noData}</p>
          <p><strong>{t.finalUrl}:</strong> {https.final_url ?? t.noData}</p>
        </div>
      ) : null,
    },
    {
      key: "tls",
      label: t.tls,
      status:
        issuerError ? t.noData : tls?.valid === true && tls.expired !== true
          ? t.valid
          : tls?.expired === true
            ? t.expired
            : tls?.valid === false
              ? t.invalid
              : t.noData,
      good: tls?.valid === true && tls.expired !== true,
      value:
        issuerError ? (language === "ru" ? "Не удалось подтвердить издателя сертификата" : "Certificate issuer could not be verified")
          : tls?.valid === true && tls.expired !== true
          ? t.valid
          : tls?.expired === true
            ? t.expired
            : tls?.valid === false
              ? t.invalid
              : t.noData,
      details: tls ? (
        <div className="friendly-details">
          <p><strong>{t.daysLeft}:</strong> {tls.days_until_expiration ?? t.noData}</p>
          <p><strong>{t.certificateUntil}:</strong> {tls.not_after ?? t.noData}</p>
        </div>
      ) : null,
    },
  ];

  return (
    <Routes>
      {!online && !standalone && <>
      <Route path="/privacy" element={<PrivacyPage />} />
      <Route path="/login" element={<AuthPage />} />
      <Route path="/register" element={<AuthPage />} />
      <Route path="/history" element={<HistoryPage />} />
      <Route path="/report/:id" element={<ReportPage />} />
      </>}


      <Route
        path="*"
        element={
          <div className={standalone ? "app-shell desktop-app" : "app-shell"}>
            <header className="topbar"
              onMouseDown={event => {
                if (standalone && event.button === 0 && !(event.target as Element).closest("a, button")) {
                  windowHost?.postMessage(event.detail === 2 ? "toggle-fullscreen" : "drag");
                }
              }}>
              <Link className="brand" to="/" aria-label="SecureCheck home">
                <span className="brand-mark">
                  <svg viewBox="0 0 40 40" aria-hidden="true">
                    <path d="M20 3 34 8v10c0 9-5.8 15-14 19C11.8 33 6 27 6 18V8l14-5Z" />
                    <path d="m13 20 5 5 10-11" />
                  </svg>
                </span>
                <span>Secure<span className="brand-light">Check</span></span>
              </Link>

              {!standalone && !dnsOnly && <nav className="desktop-nav">
                <a href="#features">{t.navFeatures}</a>
                <a href="#how">{t.navHow}</a>
                {!online && !standalone && <Link to="/history">{t.navHistory}</Link>}
              </nav>}

              <div className="topbar-actions">
                <div className="language-picker">
                  <button
                    type="button"
                    className="language-trigger"
                    aria-label="Select language"
                    aria-haspopup="listbox"
                    aria-expanded={languageMenuOpen}
                    onClick={() => setLanguageMenuOpen(!languageMenuOpen)}
                  >
                    <span className="language-globe">◎</span>
                    <span className="language-current">
                      {language === "ru" ? "Русский (RU)" : "English (EN)"}
                    </span>
                    <span className={`language-chevron ${languageMenuOpen ? "is-open" : ""}`}>⌄</span>
                  </button>

                  {languageMenuOpen && (
                    <div className="language-options" role="listbox" aria-label="Language">
                      <button
                        type="button"
                        role="option"
                        aria-selected={language === "ru"}
                        className={`language-option ${language === "ru" ? "selected" : ""}`}
                        onClick={() => {
                          setLanguage("ru");
                          setLanguageMenuOpen(false);
                        }}
                      >
                        <span>🇷🇺</span><span>Русский (RU)</span>
                        {language === "ru" && <span className="language-check">✓</span>}
                      </button>
                      <button
                        type="button"
                        role="option"
                        aria-selected={language === "en"}
                        className={`language-option ${language === "en" ? "selected" : ""}`}
                        onClick={() => {
                          setLanguage("en");
                          setLanguageMenuOpen(false);
                        }}
                      >
                        <span>🇬🇧</span><span>English (EN)</span>
                        {language === "en" && <span className="language-check">✓</span>}
                      </button>
                    </div>
                  )}
                </div>
                  {!online && !standalone && <div className="profile-menu">
                    <button
                      type="button"
                      className="profile-trigger"
                      aria-label={language === "ru" ? "Профиль" : "Profile"}
                      aria-expanded={profileMenuOpen}
                      onClick={() => setProfileMenuOpen(!profileMenuOpen)}
                    >
                      <svg viewBox="0 0 24 24" aria-hidden="true">
                        <circle cx="12" cy="8" r="4" />
                        <path d="M4 21c0-4.2 3.6-7 8-7s8 2.8 8 7" />
                      </svg>
                    </button>

                    {profileMenuOpen && (
                      <div className="profile-dropdown">
                        {isLoggedIn ? (
                          <>
                            <div className="profile-menu-heading">
                              {language === "ru" ? "Ваш аккаунт" : "Your account"}
                            </div>
                            <Link
                              to="/history"
                              className="profile-menu-item"
                              onClick={() => setProfileMenuOpen(false)}
                            >
                              {language === "ru" ? "История проверок" : "Scan history"}
                            </Link>
                            <button
                              type="button"
                              className="profile-menu-item profile-logout"
                              onClick={async () => {
                                const response = await fetch('/api/auth/logout', { method: 'POST' });
                                if (!response.ok) return;
                                localStorage.removeItem("securecheck_access_token");
                                sessionStorage.removeItem("securecheck_registration_email");
                                setIsLoggedIn(false);
                                setProfileMenuOpen(false);
                                window.location.href = "/";
                              }}
                            >
                              {language === "ru" ? "Выйти" : "Sign out"}
                            </button>
                          </>
                        ) : (
                          <>
                            <Link
                              to="/login"
                              className="profile-menu-item"
                              onClick={() => setProfileMenuOpen(false)}
                            >
                              {language === "ru" ? "Войти" : "Sign in"}
                            </Link>
                            <Link
                              to="/register"
                              className="profile-menu-item"
                              onClick={() => setProfileMenuOpen(false)}
                            >
                              {language === "ru" ? "Создать аккаунт" : "Create account"}
                            </Link>
                          </>
                        )}
                      </div>
                    )}
                  </div>}

                  {standalone && <div className="window-controls">
                    <button type="button" aria-label={language === "ru" ? "Свернуть" : "Minimize"}
                      onClick={() => windowHost?.postMessage("minimize")}><span className="minimize-icon" /></button>
                    <button type="button" className={fullscreen ? "window-toggle exit-fullscreen" : "window-toggle"}
                      aria-label={fullscreen ? (language === "ru" ? "В окно" : "Restore") : (language === "ru" ? "На весь экран" : "Full screen")}
                      onClick={() => windowHost?.postMessage("toggle-fullscreen")}><span className="toggle-icon" /></button>
                    <button type="button" className="window-close" aria-label={language === "ru" ? "Закрыть" : "Close"}
                      onClick={() => windowHost?.postMessage("close")}><span className="close-icon" /></button>
                  </div>}
                  {!standalone && <a className="header-cta" href={online ? downloadUrl : "#scanner"}>
                    {online ? (language === 'ru' ? 'Скачать EXE' : 'Download EXE') : t.scan} <span aria-hidden="true">↗</span>
                  </a>}

              </div>
            </header>

            <main>
              <section className="hero" id="scanner">
                <div className="hero-glow" />
                <div className="hero-copy">
                  <div className="eyebrow"><span className="live-dot" />{t.badge}</div>
                  <h1>{t.titleStart}<br /><span>{t.titleEnd}</span></h1>
                  <p className='hero-description'>{dnsOnly
                    ? (language === 'ru' ? 'Проверьте DNS, SPF и DMARC онлайн. Для проверки HTTPS, TLS и заголовков скачайте приложение для Windows.' : 'Check DNS, SPF and DMARC online. Download the Windows app for HTTPS, TLS and header checks.')
                    : t.subtitle}</p>

                  <form className="scan-form" onSubmit={handleScan} aria-busy={loading}>
                    <div className="input-wrap">
                      <svg viewBox="0 0 24 24" aria-hidden="true">
                        <circle cx="11" cy="11" r="7" />
                        <path d="m16 16 5 5" />
                      </svg>
                      <input
                        value={domain}
                        disabled={loading}
                        maxLength={2048}
                        onChange={(event) => setDomain(event.target.value)}
                        placeholder={t.placeholder}
                        aria-label={t.placeholder}
                        autoComplete="url"
                        required
                      />
                    </div>
                    <button className="scan-button" type="submit" disabled={loading}>
                      {loading ? t.scanning : t.scan}
                      {!loading && <span aria-hidden="true"> ↗</span>}
                    </button>
                  </form>

                  <p className="privacy-note">
                    <svg viewBox="0 0 24 24" aria-hidden="true">
                      <rect x="5" y="10" width="14" height="11" rx="2" />
                      <path d="M8 10V7a4 4 0 0 1 8 0v3" />
                    </svg>
                    {standalone
                      ? (language === "ru" ? "DNS, SPF, DMARC, HTTPS, TLS и HTTP-заголовки" : "DNS, SPF, DMARC, HTTPS, TLS and HTTP headers")
                      : online ? <a href={downloadUrl}>
                        {language === "ru" ? "Скачать SecureCheck для Windows x64" : "Download SecureCheck for Windows x64"}
                      </a> : t.privacy}
                  </p>

                  {standalone && <label className='dns-option'>
                    <input type='checkbox' checked={fallback} disabled={loading}
                      onChange={event => setFallback(event.target.checked)} />
                    {language === 'ru' ? 'При сбое DNS запросить записи через Google или Cloudflare' : 'Use Google or Cloudflare if DNS fails'}
                  </label>}
                  {dnsOnly && <p className='dns-option'>{language === 'ru'
                    ? 'Для проверки имя домена отправляется в Google DNS или Cloudflare.'
                    : 'The domain is sent to Google DNS or Cloudflare for lookup.'}</p>}
                  {error && <div className="error-message" role="alert">{error}</div>}
                </div>

                  <div className="hero-visual" aria-label="Security analytics illustration">
                  <div className="orbit orbit-one" />
                  <div className="orbit orbit-two" />
                  <div className="visual-grid" />
                  <div className="shield-core">
                    <svg viewBox="0 0 100 100" aria-hidden="true">
                      <path d="M50 7 83 19v25c0 22-14 38-33 49C31 82 17 66 17 44V19L50 7Z" />
                      <path d="m34 49 11 11 22-24" />
                    </svg>
                    <span className="core-pulse" />
                  </div>
                  {!dnsOnly && <div className="floating-chip chip-top">
                    <span className="chip-icon">↗</span>
                    <span><b>HTTPS / TLS</b><small>{language === "ru" ? "Шифрование соединения" : "Encrypted connection"}</small></span>
                    <span className="chip-status">●</span>
                  </div>}
                  <div className="floating-chip chip-bottom">
                    <span className="chip-icon">{`{ }`}</span>
                    <span><b>DNS / DMARC</b><small>{language === "ru" ? "Настройки домена" : "Domain configuration"}</small></span>
                    <span className="chip-status">●</span>
                  </div>
                  {!standalone && <div className="visual-caption"><span className="live-dot" /><span>DOMAIN INTELLIGENCE</span></div>}
                </div>
              </section>

              {!standalone && !dnsOnly && <section className="trust-strip">
                <div><span className="strip-number">01</span><span>DNS & EMAIL SECURITY</span></div>
                <div><span className="strip-number">02</span><span>HTTPS & TLS ANALYSIS</span></div>
                <div><span className="strip-number">03</span><span>SECURITY HEADERS</span></div>
                <div><span className="strip-number">04</span><span>RISK SCORE</span></div>
              </section>}

              {result && (
                <section className="results-section section-wrap" id="results">
                  <div className="section-heading">
                    <div>
                      <div className="eyebrow"><span className="live-dot" />{t.report}</div>
                      <h2>{result.domain ?? domain}</h2>
                    </div>
                    <span className="result-badge">{dnsOnly ? "DNS" : t.available}</span>
                  </div>

                  <div className="results-grid">
                    {!dnsOnly && <article className="result-card score-card">
                      <span className="card-label">{t.score}</span>
                      <div className="score-number">{score ?? "—"}{typeof score === "number" && <span>/100</span>}</div>
                      <div className="score-track">
                        <div
                          className="score-fill"
                          style={{
                            width: `${typeof score === "number" ? Math.max(0, Math.min(100, score)) : 0}%`,
                          }}
                        />
                      </div>
                      <div className="score-grade">{t.grade}: {gradeLabel}</div>
                      {typeof score === "number" && findings.some(item => item.deduction) && (
                        <ul className="score-breakdown">
                          {findings.filter(item => item.deduction).map(item => (
                            <li key={item.check}>
                              <span>{result.security_headers?.assessment?.[item.check]?.name ??
                                (item.check === "https" ? "HTTPS" : t.tls)}</span>
                              <strong>−{item.deduction}</strong>
                            </li>
                          ))}
                        </ul>
                      )}
                      {result.security_score?.disclaimer && (
                        <p className="score-disclaimer">
                          {typeof score === "number" ? t.disclaimer : language === "ru"
                            ? "Для оценки недостаточно данных о HTTPS, TLS или HTTP-заголовках."
                            : "There is insufficient HTTPS, TLS or HTTP header data to calculate a score."}
                        </p>
                      )}
                    </article>}

                    {checks.filter(check => !dnsOnly || !["https", "tls"].includes(check.key)).map((check) => (
                      <article className="result-card" key={check.key}>
                        <span className="card-label">{check.label}</span>
                        <div className="check-card-value">{check.status}</div>
                        <div className={`check-value ${check.good ? "text-good" : ""}`}>
                          {check.value}
                        </div>
                        
                          {check.details && (
                            <div className="check-details">
                              <button
                                type="button"
                                className="details-toggle"
                                aria-expanded={expandedRecords.includes(check.key)}
                                onClick={() => {
                                  setExpandedRecords((current) =>
                                    current.includes(check.key)
                                      ? current.filter((key) => key !== check.key)
                                      : [...current, check.key]
                                  );
                                }}
                              >
                                {expandedRecords.includes(check.key)
                                  ? t.hideDetails
                                  : t.details}
                                <span aria-hidden="true">
                                  {expandedRecords.includes(check.key) ? "−" : "+"}
                                </span>
                              </button>

                              {expandedRecords.includes(check.key) && (
                                <div className="check-details-content">
                                  {check.details}
                                </div>
                              )}
                            </div>
                          )}

                      </article>
                    ))}
                  </div>

                  {result.security_headers?.assessment && (
                    <article className="result-card header-assessment">
                      <h3>{t.headers}</h3>
                      <div className="assessment-list">
                        {Object.entries(result.security_headers.assessment)
                          .filter(([key]) => key !== "content_security_policy_report_only")
                          .map(([key, item]) => (
                            <div className="assessment-row" key={key}>
                              <div>
                                <strong>{item.name ?? key}</strong>
                                {item.description && <p>{item.description}</p>}
                                {item.message && <p>{item.message}</p>}
                              </div>
                              <span
                                className={`assessment-status ${
                                  item.status === "present"
                                    ? "good"
                                    : item.status === "report_only"
                                      ? "neutral"
                                      : item.status === "missing"
                                        ? "warning"
                                        : "neutral"
                                }`}
                              >
                                {item.status === "report_only"
                                  ? t.reportOnly
                                  : item.status === "present"
                                    ? t.present
                                    : item.status === "missing"
                                      ? t.missing
                                      : t.noData}
                              </span>
                            </div>
                          ))}
                      </div>
                    </article>
                  )}

                  {recommendations.length > 0 && (
                    <article className="result-card recommendations-card">
                      <h3>{t.recommendations}</h3>
                      <div className="report-findings">
                        {recommendations.map((item, index) => (
                          <article className="report-finding" key={`${item.title}-${index}`}>
                            <div className="report-finding-heading">
                              <h3>{item.title || (language === "ru" ? "Рекомендация" : "Recommendation")}</h3>
                              <span className={`severity-${item.severity.toLowerCase()}`}>
                                {language === "ru"
                                  ? item.severity === "high"
                                    ? t.priorityHigh
                                    : item.severity === "medium"
                                      ? t.priorityMedium
                                      : t.priorityLow
                                  : item.severity === "high"
                                    ? t.priorityHigh
                                    : item.severity === "medium"
                                      ? t.priorityMedium
                                      : t.priorityLow}
                              </span>
                            </div>
                            {item.message && <p>{item.message}</p>}
                            <p className="report-recommendation">
                              <strong>{t.whatToDo}</strong>{" "}{item.recommendation}
                            </p>
                          </article>
                        ))}
                      </div>
                    </article>
                  )}

                  {result.id !== undefined && (
                    <div className="full-report-link">
                      <Link to={`/report/${result.id}`}>{t.reportLink} ↗</Link>
                    </div>
                  )}
                </section>
              )}

              {!standalone && !dnsOnly && <>
              <section className="features-section section-wrap" id="features">
                <div className="section-heading">
                  <div><div className="eyebrow">SECURECHECK PLATFORM</div><h2>{t.featuresTitle}</h2></div>
                  <span className="section-index">01 — 03</span>
                </div>
                <div className="feature-grid">
                  <article className="feature-card">
                    <span className="feature-icon">⌘</span><span className="feature-index">01 / DNS</span>
                    <h3>{t.feature1}</h3><p>{t.feature1Text}</p><span className="feature-arrow">↗</span>
                  </article>
                  <article className="feature-card">
                    <span className="feature-icon">⌁</span><span className="feature-index">02 / ENCRYPTION</span>
                    <h3>{t.feature2}</h3><p>{t.feature2Text}</p><span className="feature-arrow">↗</span>
                  </article>
                  <article className="feature-card">
                    <span className="feature-icon">◈</span><span className="feature-index">03 / HTTP</span>
                    <h3>{t.feature3}</h3><p>{t.feature3Text}</p><span className="feature-arrow">↗</span>
                  </article>
                </div>
              </section>

              <section className="how-section section-wrap" id="how">
                <div className="eyebrow">SIMPLE WORKFLOW</div>
                <h2>{t.howTitle}</h2>
                <div className="steps-grid">
                  {[t.step1, t.step2, t.step3].map((step, index) => (
                    <div className="step-item" key={step}>
                      <span className="step-number">0{index + 1}</span><p>{step}</p>
                    </div>
                  ))}
                </div>
              </section>
              </>}
            </main>

            {!standalone && <footer className="footer">
              <Link className="brand" to="/">
                <span className="brand-mark">
                  <svg viewBox="0 0 40 40" aria-hidden="true">
                    <path d="M20 3 34 8v10c0 9-5.8 15-14 19C11.8 33 6 27 6 18V8l14-5Z" />
                    <path d="m13 20 5 5 10-11" />
                  </svg>
                </span>
                <span>Secure<span className="brand-light">Check</span></span>
              </Link>
              <p>{t.footer}</p>
              <span className="footer-version">SECURECHECK / 01.0</span>
            </footer>}
          </div>
        }
      />
    </Routes>
  );
}

export default App;
