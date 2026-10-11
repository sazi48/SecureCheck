
import { useState, type FormEvent } from "react";
import "./App.css";
import { Link, Route, Routes } from "react-router-dom";
import HistoryPage from "./pages/HistoryPage";
import ReportPage from "./pages/ReportPage";

type Language = "ru" | "en";

type ScanResult = {
  domain?: string;
  dns?: { [key: string]: unknown };
  spf?: unknown;
  dmarc?: unknown;
  https?: { [key: string]: unknown };
  tls?: { [key: string]: unknown };
  security_headers?: {
    available?: boolean;
    status_code?: number | null;
    headers?: Record<string, string | null>;
    assessment?: Record<
      string,
      {
        name?: string;
        present?: boolean;
        status?: string;
        message?: string;
        description?: string;
      }
    >;
  };
  security_score?: {
    score?: number | null;
    grade?: string;
    recommendations?: string[];
  };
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
    placeholder: "Введите домен, например example.com",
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
      "Не удалось выполнить проверку. Убедитесь, что FastAPI запущен и домен корректен.",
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
    placeholder: "Enter a domain, e.g. example.com",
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
      "Scan failed. Make sure FastAPI is running and the domain is valid.",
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
  },
};

function displayValue(value: unknown, language: Language): string {
  if (value === null || value === undefined || value === "") {
    return language === "ru" ? "Нет данных" : "No data";
  }

  if (typeof value === "boolean") {
    if (language === "ru") {
      return value ? "Да" : "Нет";
    }

    return value ? "Yes" : "No";
  }

  if (typeof value === "object") {
    return JSON.stringify(value, null, 2);
  }

  return String(value);
}

function App() {
  const [language, setLanguage] = useState<Language>("ru");
  const [languageMenuOpen, setLanguageMenuOpen] = useState(false);
  const [domain, setDomain] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<ScanResult | null>(null);

  const t = translations[language];

  async function handleScan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    const normalizedDomain = domain.trim();

    if (!normalizedDomain) {
      return;
    }

    setLoading(true);
    setError("");
    setResult(null);

    try {
      const response = await fetch("http://127.0.0.1:8000/api/scan", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ domain: normalizedDomain }),
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const data: ScanResult = await response.json();
      setResult(data);
    } catch {
      setError(t.error);
    } finally {
      setLoading(false);
    }
  }

  const score = result?.security_score?.score;
  const grade = result?.security_score?.grade;
  const recommendations = result?.security_score?.recommendations;

  const checks = [
    { key: "dns", label: t.dns, value: result?.dns },
    { key: "spf", label: t.spf, value: result?.spf },
    { key: "dmarc", label: t.dmarc, value: result?.dmarc },
    { key: "https", label: t.https, value: result?.https },
    { key: "tls", label: t.tls, value: result?.tls },
  ];

  return (
    <Routes>
      <Route path="/history" element={<HistoryPage />} />
      <Route path="/report/:id" element={<ReportPage />} />

      <Route
        path="*"
        element={
          <div className="app-shell">
            <header className="topbar">
              <Link className="brand" to="/" aria-label="SecureCheck home">
                <span className="brand-mark">
                  <svg viewBox="0 0 40 40" aria-hidden="true">
                    <path d="M20 3 34 8v10c0 9-5.8 15-14 19C11.8 33 6 27 6 18V8l14-5Z" />
                    <path d="m13 20 5 5 10-11" />
                  </svg>
                </span>
                <span>
                  Secure<span className="brand-light">Check</span>
                </span>
              </Link>

              <nav className="desktop-nav">
                <a href="/#features">{t.navFeatures}</a>
                <a href="/#how">{t.navHow}</a>
                <Link to="/history">{t.navHistory}</Link>
              </nav>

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

                    <span
                      className={`language-chevron ${
                        languageMenuOpen ? "is-open" : ""
                      }`}
                    >
                      ⌄
                    </span>
                  </button>

                  {languageMenuOpen && (
                    <div
                      className="language-options"
                      role="listbox"
                      aria-label="Language"
                    >
                      <button
                        type="button"
                        role="option"
                        aria-selected={language === "ru"}
                        className={`language-option ${
                          language === "ru" ? "selected" : ""
                        }`}
                        onClick={() => {
                          setLanguage("ru");
                          setLanguageMenuOpen(false);
                        }}
                      >
                        <span>🇷🇺</span>
                        <span>Русский (RU)</span>
                        {language === "ru" && (
                          <span className="language-check">✓</span>
                        )}
                      </button>

                      <button
                        type="button"
                        role="option"
                        aria-selected={language === "en"}
                        className={`language-option ${
                          language === "en" ? "selected" : ""
                        }`}
                        onClick={() => {
                          setLanguage("en");
                          setLanguageMenuOpen(false);
                        }}
                      >
                        <span>🇬🇧</span>
                        <span>English (EN)</span>
                        {language === "en" && (
                          <span className="language-check">✓</span>
                        )}
                      </button>
                    </div>
                  )}
                </div>

                <a className="header-cta" href="/#scanner">
                  {t.scan} <span aria-hidden="true">↗</span>
                </a>
              </div>
            </header>

            <main>
              <section className="hero" id="scanner">
                <div className="hero-glow" />

                <div className="hero-copy">
                  <div className="eyebrow">
                    <span className="live-dot" />
                    {t.badge}
                  </div>

                  <h1>
                    {t.titleStart}
                    <br />
                    <span>{t.titleEnd}</span>
                  </h1>

                  <p className="hero-description">{t.subtitle}</p>

                  <form className="scan-form" onSubmit={handleScan}>
                    <div className="input-wrap">
                      <svg viewBox="0 0 24 24" aria-hidden="true">
                        <circle cx="11" cy="11" r="7" />
                        <path d="m16 16 5 5" />
                      </svg>

                      <input
                        value={domain}
                        onChange={(event) => setDomain(event.target.value)}
                        placeholder={t.placeholder}
                        aria-label={t.placeholder}
                        autoComplete="url"
                        required
                      />
                    </div>

                    <button
                      className="scan-button"
                      type="submit"
                      disabled={loading}
                    >
                      {loading ? t.scanning : t.scan}
                      {!loading && <span aria-hidden="true"> ↗</span>}
                    </button>
                  </form>

                  <p className="privacy-note">
                    <svg viewBox="0 0 24 24" aria-hidden="true">
                      <rect x="5" y="10" width="14" height="11" rx="2" />
                      <path d="M8 10V7a4 4 0 0 1 8 0v3" />
                    </svg>
                    {t.privacy}
                  </p>

                  {error && (
                    <div className="error-message" role="alert">
                      {error}
                    </div>
                  )}
                </div>

                <div
                  className="hero-visual"
                  aria-label="Security analytics illustration"
                >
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

                  <div className="floating-chip chip-top">
                    <span className="chip-icon">↗</span>
                    <span>
                      <b>HTTPS / TLS</b>
                      <small>Encrypted connection</small>
                    </span>
                    <span className="chip-status">●</span>
                  </div>

                  <div className="floating-chip chip-bottom">
                    <span className="chip-icon">{`{ }`}</span>
                    <span>
                      <b>DNS / DMARC</b>
                      <small>Domain configuration</small>
                    </span>
                    <span className="chip-status">●</span>
                  </div>

                  <div className="visual-caption">
                    <span className="live-dot" />
                    <span>DOMAIN INTELLIGENCE</span>
                  </div>
                </div>
              </section>

              <section className="trust-strip">
                <div>
                  <span className="strip-number">01</span>
                  <span>DNS & EMAIL SECURITY</span>
                </div>
                <div>
                  <span className="strip-number">02</span>
                  <span>HTTPS & TLS ANALYSIS</span>
                </div>
                <div>
                  <span className="strip-number">03</span>
                  <span>SECURITY HEADERS</span>
                </div>
                <div>
                  <span className="strip-number">04</span>
                  <span>RISK SCORE</span>
                </div>
              </section>

              {result && (
                <section
                  className="results-section section-wrap"
                  id="results"
                >
                  <div className="section-heading">
                    <div>
                      <div className="eyebrow">
                        <span className="live-dot" /> {t.report}
                      </div>
                      <h2>{result.domain ?? domain}</h2>
                    </div>
                    <span className="result-badge">{t.available}</span>
                  </div>

                  <div className="results-grid">
                    <article className="result-card score-card">
                      <span className="card-label">{t.score}</span>

                      <div className="score-number">
                        {score ?? "—"}<span>/100</span>
                      </div>

                      <div className="score-track">
                        <div
                          className="score-fill"
                          style={{
                            width: `${
                              typeof score === "number"
                                ? Math.max(0, Math.min(100, score))
                                : 0
                            }%`,
                          }}
                        />
                      </div>

                      <div className="score-grade">
                        {t.grade}: {grade ?? "unknown"}
                      </div>
                    </article>

                    {checks.map((check) => (
                      <article className="result-card" key={check.key}>
                        <span className="card-label">{check.label}</span>

                        <div className="check-card-value">
                          {check.value === undefined ? "—" : t.available}
                        </div>

                        <pre className="json-preview">
                          {displayValue(check.value, language)}
                        </pre>
                      </article>
                    ))}
                  </div>

                  {result.security_headers?.assessment && (
                    <article className="result-card header-assessment">
                      <h3>{t.headers}</h3>

                      <div className="assessment-list">
                        {Object.entries(
                          result.security_headers.assessment,
                        ).map(([key, item]) => (
                          <div className="assessment-row" key={key}>
                            <div>
                              <strong>{item.name ?? key}</strong>
                              {item.message && <p>{item.message}</p>}
                            </div>

                            <span
                              className={`assessment-status ${
                                item.present ? "good" : "warning"
                              }`}
                            >
                              {item.status === "report_only"
                                ? t.reportOnly
                                : item.present
                                  ? t.present
                                  : t.missing}
                            </span>
                          </div>
                        ))}
                      </div>
                    </article>
                  )}

                  {recommendations && recommendations.length > 0 && (
                    <article className="result-card recommendations-card">
                      <h3>{t.recommendations}</h3>
                      <ul>
                        {recommendations.map((recommendation, index) => (
                          <li key={`${index}-${recommendation}`}>
                            {recommendation}
                          </li>
                        ))}
                      </ul>
                    </article>
                  )}
                </section>
              )}

              <section className="features-section section-wrap" id="features">
                <div className="section-heading">
                  <div>
                    <div className="eyebrow">SECURECHECK PLATFORM</div>
                    <h2>{t.featuresTitle}</h2>
                  </div>
                  <span className="section-index">01 — 03</span>
                </div>

                <div className="feature-grid">
                  <article className="feature-card">
                    <span className="feature-icon">⌘</span>
                    <span className="feature-index">01 / DNS</span>
                    <h3>{t.feature1}</h3>
                    <p>{t.feature1Text}</p>
                    <span className="feature-arrow">↗</span>
                  </article>

                  <article className="feature-card">
                    <span className="feature-icon">⌁</span>
                    <span className="feature-index">02 / ENCRYPTION</span>
                    <h3>{t.feature2}</h3>
                    <p>{t.feature2Text}</p>
                    <span className="feature-arrow">↗</span>
                  </article>

                  <article className="feature-card">
                    <span className="feature-icon">◈</span>
                    <span className="feature-index">03 / HTTP</span>
                    <h3>{t.feature3}</h3>
                    <p>{t.feature3Text}</p>
                    <span className="feature-arrow">↗</span>
                  </article>
                </div>
              </section>

              <section className="how-section section-wrap" id="how">
                <div className="eyebrow">SIMPLE WORKFLOW</div>
                <h2>{t.howTitle}</h2>

                <div className="steps-grid">
                  {[t.step1, t.step2, t.step3].map((step, index) => (
                    <div className="step-item" key={step}>
                      <span className="step-number">0{index + 1}</span>
                      <p>{step}</p>
                    </div>
                  ))}
                </div>
              </section>
            </main>

            <footer className="footer">
              <Link className="brand" to="/">
                <span className="brand-mark">
                  <svg viewBox="0 0 40 40" aria-hidden="true">
                    <path d="M20 3 34 8v10c0 9-5.8 15-14 19C11.8 33 6 27 6 18V8l14-5Z" />
                    <path d="m13 20 5 5 10-11" />
                  </svg>
                </span>
                <span>
                  Secure<span className="brand-light">Check</span>
                </span>
              </Link>

              <p>{t.footer}</p>
              <span className="footer-version">SECURECHECK / 01.0</span>
            </footer>
          </div>
        }
      />
    </Routes>
  );
}

export default App;
