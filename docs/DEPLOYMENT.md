# Публикация SecureCheck

## Сайт

Сборка `npm run build --prefix frontend -- --mode portfolio` работает на GitHub Pages. Браузер запрашивает DNS через Google Public DNS и при ошибке через Cloudflare. В запрос передаётся имя домена. Для полного отчёта нужен отдельный API.

Запусти `python -m uvicorn app.public_scan:app --host 127.0.0.1 --port 8000` за HTTPS-прокси. Прокси должен передавать адрес клиента только от доверенного узла. API принимает запросы с https://sazi48.github.io и ограничивает частоту до пяти проверок в минуту на IP в одном процессе. Для публичного сервера настрой ограничение трафика на прокси и запрет исходящих подключений к локальным сетям, служебным адресам и метаданным облака. Разреши DNS к выбранному резолверу и HTTPS к публичным адресам. Проверь ограничения на тестовом сервере до публикации.

Укажи адрес API без завершающего слеша в переменной VITE_SCAN_API_URL при сборке portfolio и опубликуй frontend/portfolio-dist в gh-pages. Проверь запросы с сайта и отклонение постороннего Origin. Проверка Origin сама по себе не защищает API от произвольных клиентов.

## Подпись EXE

Для Microsoft Artifact Signing нужен подтверждённый профиль издателя. Настрой федеративный доступ GitHub Actions для тегов релизов и разреши подпись только выбранным профилем. В переменных репозитория укажи AZURE_CLIENT_ID, AZURE_TENANT_ID, AZURE_SUBSCRIPTION_ID, SIGNING_ENDPOINT, SIGNING_ACCOUNT и SIGNING_PROFILE. При заданном SIGNING_PROFILE сборка подписывает EXE и проверяет Authenticode перед публикацией. Без профиля выпуск остаётся без подписи.

[Microsoft Artifact Signing](https://github.com/Azure/artifact-signing-action)
