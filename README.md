# SecureCheck

## Портфолио

Демонстрационная сборка показывает отчёт для вымышленного домена studio.example. Она работает без API, регистрации и базы данных. Для сборки выполни в каталоге frontend команды `npm ci` и `npm run build -- --mode portfolio`. Публикуй только содержимое frontend/portfolio-dist. Для бесплатного GitHub Pages можно использовать отдельный публичный репозиторий со статическими файлами.

SecureCheck — веб-сервис для проверки базовых параметров безопасности домена.

Пользователь регистрируется, проверяет домен и просматривает свои отчёты. Сканер анализирует DNS, SPF, DMARC, HTTPS, TLS и HTTP-заголовки. Итоговая оценка зависит от доступных данных.

## Запуск на восстановленном компьютере

Открой PowerShell 7 в корне проекта.

```powershell
.\start.ps1
.\test.ps1
```

Открой [интерфейс](http://127.0.0.1:5173/) или [документацию API](http://127.0.0.1:8000/docs). Для проверки зависимостей npm через сеть запусти `.\test.ps1 -Audit`.

## Установка на Windows

1. Установи PowerShell 7.2 или новее, Python 3.11 с Windows Launcher либо uv, Node.js 24 с npm.
2. Скачай [бинарные файлы PostgreSQL 17 для Windows x64](https://www.enterprisedb.com/download-postgresql-binaries). Распакуй каталог pgsql в .local так, чтобы появился .local/pgsql/bin/initdb.exe.
3. Выполни `.\setup.ps1`. При первом запуске скрипт создаёт .venv, устанавливает зависимости, генерирует .env по шаблону и подготавливает локальный кластер. Повторный запуск сохраняет существующие настройки. Для уже заполненного локального кеша доступен `.\setup.ps1 -Offline`.
4. Выполни `.\start.ps1`. Скрипт проверяет состояние PostgreSQL, применяет миграции и запускает API и Vite на loopback.

Роль securecheck владеет базами securecheck и securecheck_test. Локальный кластер использует порт 55432. При ручной настройке создай эту роль и базы заранее. Для подключения укажи параметры из .env.example в .env. Пароль администратора локального кластера хранится в .local/admin.pw. Держи .env и .local вне Git.

## Архитектура

React 19 и TypeScript обращаются к FastAPI через fetch. SQLAlchemy и psycopg работают с PostgreSQL. Alembic управляет схемой. JWT действует 30 минут. Подробности в [описании архитектуры](docs/ARCHITECTURE.md).

## Миграции и проверки

```powershell
.\.venv\Scripts\python.exe -m alembic history
.\.venv\Scripts\python.exe -m alembic current
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m alembic check
```

Перед обновлением существующей базы сделай резервную копию. При несовместимой таблице scans проверь её структуру и текущую ревизию. Для тестовой базы задай DB_NAME=securecheck_test в отдельном сеансе PowerShell. Тесты pytest используют SQLite в памяти. Скрипт test.ps1 дополнительно проверяет подключённую схему PostgreSQL, линтер и сборку.

## Если запуск не удался

- При ошибке подключения проверь порт 55432, состояние кластера и настройки .env. Лог PostgreSQL находится в .local/postgres.log.
- При занятом порте 8000 или 5173 проверь, какой процесс его использует. Для процессов, запущенных start.ps1, смотри .local/API-error.log и .local/UI-error.log.
- При ошибке установки проверь доступ к PyPI и npm. На восстановленном компьютере доступны локальные кеши.
- При ошибке TLS проверь цепочку доверия в своей сети. Подробности в [аудите](docs/SECURITY_AUDIT.md).

[Статус](docs/PROJECT_STATUS.md) · [Отчёт о восстановлении](docs/RECOVERY_REPORT.md) · [Дорожная карта](docs/ROADMAP.md)
