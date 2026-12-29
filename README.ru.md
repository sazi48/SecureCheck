# SecureCheck

[English](README.md) · **Русский**

[Скачать для Windows x64](https://github.com/sazi48/SecureCheck/releases/latest) · [Демо](https://sazi48.github.io/SecureCheck/) · [Архитектура](docs/ARCHITECTURE.md)

SecureCheck проверяет настройки вашего домена и объясняет, что можно улучшить. Приложение выполняет проверки на вашем компьютере. Онлайн-демо показывает пример отчёта для вымышленного домена.

![Отчёт SecureCheck](docs/preview.png)

## Запуск на Windows

1. Скачайте `SecureCheck-Windows-x64.zip` из раздела Releases и распакуйте весь архив.
2. Запустите `SecureCheck.cmd`. Если браузер не открылся, скопируйте адрес из окна терминала.
3. Введите домен своего сайта без протокола и пути, например `example.com`. Нажмите «Проверить домен».
4. Для остановки нажмите Ctrl+C в терминале.

Python входит в архив. Учётная запись и база данных для этой версии не нужны. Отчёт доступен до обновления страницы. Для проверки нужны интернет и доступ к DNS и TCP 443. Проверяйте только свои домены или цели, на которые у вас есть разрешение.

## Что показывает отчёт

- DNS-записи A, AAAA, MX и TXT, наличие SPF и DMARC.
- Ответ HTTPS, действительность сертификата TLS и срок его действия.
- Заголовки безопасности и рекомендации по настройке.

Оценка отражает доступные результаты. При недостающих данных она может отсутствовать. Проверка не гарантирует безопасность сайта.

## Запуск из исходников

Понадобятся Python 3.11 и Node.js 24 с npm. В PowerShell из корня проекта выполните

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
npm ci --prefix frontend
npm run build --prefix frontend -- --mode desktop
.\.venv\Scripts\python -m app.desktop
```

Для полной версии с регистрацией и историей нужны PowerShell 7.2+ и [PostgreSQL 17](https://www.enterprisedb.com/download-postgresql-binaries). Распакуйте каталог pgsql в .local, затем выполните `.\setup.ps1`, `.\start.ps1` и откройте http://127.0.0.1:5173/. Проверки запускаются через `.\test.ps1`.

[Безопасность](docs/SECURITY_AUDIT.md) · [Изменения](docs/CHANGELOG.md) · [Сообщить об ошибке](https://github.com/sazi48/SecureCheck/issues/new)
