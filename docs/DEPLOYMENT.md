# Публикация SecureCheck

## Сайт

Сборка `npm run build --prefix frontend -- --mode portfolio` выводит пример отчёта и ссылки на последний релиз. Опубликуй frontend/portfolio-dist в gh-pages.

## Отдельный API для тестирования

Запусти `python -m uvicorn app.public_scan:app --host 127.0.0.1 --port 8000` за HTTPS-прокси. Прокси должен передавать адрес клиента только от доверенного узла. API принимает запросы с https://sazi48.github.io и ограничивает частоту до пяти проверок в минуту на IP в одном процессе. Для публичного сервера настрой ограничение трафика на прокси и запрет исходящих подключений к локальным сетям, служебным адресам и метаданным облака. Разреши DNS к выбранному резолверу и HTTPS к публичным адресам. Проверь ограничения на тестовом сервере до публикации.

Режим portfolio работает без API. Перед подключением сервера потребуется отдельная интеграция с интерфейсом.

## Подпись EXE

Для Microsoft Artifact Signing нужен подтверждённый профиль издателя. Настрой федеративный доступ GitHub Actions для тегов релизов и разреши подпись только выбранным профилем. В переменных репозитория укажи AZURE_CLIENT_ID, AZURE_TENANT_ID, AZURE_SUBSCRIPTION_ID, SIGNING_ENDPOINT, SIGNING_ACCOUNT и SIGNING_PROFILE. При заданном SIGNING_PROFILE сборка подписывает EXE и проверяет Authenticode перед публикацией. Без профиля выпуск остаётся без подписи.

[Microsoft Artifact Signing](https://github.com/Azure/artifact-signing-action)
