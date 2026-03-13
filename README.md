# DPI Circumvention Proxy (Go)

Локальная утилита на Go для обхода DPI-блокировок (Discord и другие ресурсы) в формате модульного HTTP/HTTPS прокси.

## Архитектура

- `cmd/dpi-proxy`: точка входа, orchestration модулей.
- `internal/proxy`: локальный прокси-сервер (`HTTP` + `CONNECT`), маршрутизация трафика по blacklist-политике.
- `internal/dpi`: анти-DPI трансформации:
  - фрагментация HTTP request на несколько TCP write;
  - рандомизация регистра `Host` заголовка;
  - заготовка для обработки raw-пакетов через `gopacket`.
- `internal/doh`: DNS over HTTPS resolver (Cloudflare/Google).
- `internal/blacklist`: загрузка и автоподдержка blacklists из открытых источников:
  - Antizapret PAC;
  - GoodbyeDPI `russia-blacklist.txt`;
  - Antifilter `domains.lst`;
  - Zapret dump CSV;
  - Roskomsvoboda / Rublacklist API.
- `internal/altscanner`: авто-скан доступности альтернативных CDN/proxy endpoints.
- `internal/discord`: UDP keepalive/MTU-clamp helper для voice-каналов.


## Один файл (просто скачать и запустить)

Если нужен **один файл без структуры проекта**, используй `dpi_proxy_singlefile.go`:

```bash
go run dpi_proxy_singlefile.go -listen 127.0.0.1:8080
```

Опциональные флаги:

- `-doh cloudflare|google`
- `-refresh 30m`
- `-voice 162.159.128.233:443`

## Быстрый запуск

```bash
go mod tidy
go run ./cmd/dpi-proxy
```

Прокси поднимается на `127.0.0.1:8080`.

## Что уже реализовано

1. **DPI Circumvention**
   - фрагментация HTTP-запроса;
   - мутация `Host`-header по регистру;
   - функции для обработки raw TCP payload через `gopacket`.

2. **DoH**
   - resolver `ResolveA()` через:
     - `https://cloudflare-dns.com/dns-query`
     - `https://dns.google/resolve`

3. **Blacklist Manager**
   - расширенный seed-лист (соцсети/IT/игровые сервисы);
   - автоподгрузка «массовых» реестров и их парсинг (TXT/PAC/CSV/JSON);
   - матчинг как домена, так и поддоменов.

4. **Discord Voice Fix**
   - UDP keepalive сокет для снижения потери voice-сессий;
   - MTU clamp helper.

5. **Автоподбор альтов**
   - endpoint `/alts?candidates=host:port,...` возвращает ранжированный список доступных endpoint по latency.

## Важно

- «Все заблокированные сайты РФ» вшивать статично бессмысленно (список постоянно меняется и очень большой).
- В этой реализации покрытие достигается за счет регулярного авто-обновления сразу из нескольких публичных реестров + seed для критичных сервисов и игр.
