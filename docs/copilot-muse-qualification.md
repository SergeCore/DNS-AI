# Copilot и Meta Muse — область квалификации

Только официальные доменные имена и DNS-кандидаты, которые проходят обычный процесс допуска. Наличие домена в перечне не означает, что сервис уже работает.

| Сервис | Область |
|---|---|
| GitHub Copilot в Visual Studio | githubcopilot.com, copilot-proxy.githubusercontent.com, origin-tracker.githubusercontent.com |
| Microsoft Copilot | copilot.microsoft.com, copilot.cloud.microsoft |
| Meta AI / Muse Code | meta.ai, api.meta.ai, dev.meta.ai |

Проверены 19 опубликованных hosts-форматов RussiaFancyLists (включая smart, combined и варианты отдельных провайдеров), ревизия dea54bdf8153be6c0c50e37c9bb17975ca7d8b59. Обнаружено 12 уникальных пар для Meta AI и общего Microsoft Copilot; в этих списках отсутствовали конкретные пары GitHub Copilot API. В текущем DNS-AI есть две ранее опубликованные пары индивидуального GitHub Copilot; в локальном тесте с VPN их TLS-проверки не прошли. Обычное разрешение официальных имён на том же маршруте успешно достигло TLS. Это не подтверждённая доступность из Беларуси, не авторизация и не интеграционная проверка Visual Studio.

Новые области meta.ai и copilot.cloud.microsoft добавляются при восстановлении конфигурации для обычной квалификации. GitHub Copilot уже имел разрешённый доменный суффикс; его классификация уточнена. Ни один новый IP не добавляется напрямую, не расширяются обязательные домены и не отключаются проверки репутации, TLS или лимит IP. Учётные данные не использовались.

Документация: [GitHub Copilot: сетевые требования](https://docs.github.com/en/copilot/reference/copilot-allowlist-reference) · [Microsoft Copilot](https://learn.microsoft.com/microsoft-365/copilot/copilot-app-overview) · [Meta Muse API](https://dev.meta.ai/docs/overview).

[Главная](../README.md)
