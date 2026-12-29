# Архитектура

## Интерфейс

frontend/src/App.tsx содержит главную страницу, форму сканирования и маршруты. В pages лежат AuthPage, PrivacyPage, HistoryPage и ReportPage. React 19, TypeScript, React Router 7 и Vite 8. Запросы fetch используют относительные пути /api. Vite проксирует их на локальный API. Браузер использует HttpOnly cookie. CORS разрешает localhost и 127.0.0.1 на порту 5173.

## Сервер

app/main.py собирает FastAPI и обработчик SlowAPI. app/api/auth.py регистрирует пользователя и согласие одной транзакцией. app/core/security.py использует Argon2id и JWT HS256 на 30 минут. Запросы к истории проверяют идентификатор владельца. Список ограничен 50 последними сканированиями.

app/api/scan.py проверяет формат домена и вызывает сервисы из app/services. DNS возвращает A, AAAA, MX и TXT. SPF и DMARC определяются по TXT. HTTPS, TLS и заголовки используют проверенные публичные адреса и имя домена для TLS. security_score.py рассчитывает оценку и рекомендации. При неопределённом HTTPS или TLS либо недоступных заголовках при действительном TLS возвращается unknown. Общий контекст проверки сертификатов задаёт web_connection.py через certifi. scan_storage.py записывает результат.

## Данные

app/database.py создаёт SQLAlchemy engine и сессии через psycopg. Общая Base и модели находятся в app/models. users.email уникален. scans.result хранит JSONB. При удалении пользователя scans.user_id становится NULL, связанные согласия удаляются. migrations/env.py импортирует все три модели. В tests используются изолированные базы SQLite, отдельная проверка Alembic выполняется на PostgreSQL.

## Закрытый стенд

Отдельная база на порту 55433, HTTPS на 8443, роли мигратора и приложения, HttpOnly cookie, ограничение сканирования и проверка восстановления. [Результаты и ограничения](STAGING.md).
