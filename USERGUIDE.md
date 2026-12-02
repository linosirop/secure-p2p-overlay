# Руководство пользователя

## Требования

Проверенный CI собирает проект на Ubuntu с C++20, CMake 3.20+, Boost 1.74+, nlohmann/json 3.11+, OpenSSL 3 и Bash. Для сценариев нужен Python 3.10+. Установка зависимостей на Debian/Ubuntu:

```bash
sudo apt-get update
sudo apt-get install -y cmake g++ libboost-dev nlohmann-json3-dev libssl-dev python3
```

## Сборка и быстрый запуск

Из корня репозитория выполните:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
bash scripts/demo.sh
bash scripts/dht_demo.sh
bash scripts/tunnel_demo.sh
```

Сценарии создают отдельные временные каталоги в `results/`, используют независимые каталоги состояния и удаляют запущенные процессы при завершении. Не запускайте несколько копий с одними портами и каталогами состояния вручную.

## Команды узла

```text
overlay_node CONFIG serve
overlay_node CONFIG id
overlay_node CONFIG ping PORT TEXT
overlay_node CONFIG find-node PORT TARGET_NODE_ID_HEX
overlay_node CONFIG publish PORT [ALIAS]
overlay_node CONFIG find-value PORT RECORD_KEY_HEX
overlay_node CONFIG build-tunnel ROUTE_JSON
overlay_node CONFIG tunnel-send ROUTE_JSON TUNNEL_UUID MESSAGE
overlay_node CONFIG tunnel-close FIRST_RELAY_CONFIG TUNNEL_UUID
```

`serve` запускает узел. `id` выводит NodeID и создаёт постоянную идентичность в `state_dir`, если её ещё нет. Команды `ping`, `find-node`, `publish` и `find-value` используют адрес узла начальной связи как bootstrap. Для поиска укажите полный 64-символьный hex NodeID; для чтения — ключ записи, напечатанный `publish`.

Файл маршрута туннеля — JSON с тремя путями к конфигурациям ретрансляторов, конфигурацией адресата и TTL:

```json
{
  "relays": ["relay-1.json", "relay-2.json", "relay-3.json"],
  "destination": "destination.json",
  "ttl_seconds": 300
}
```

Сначала `build-tunnel` выводит UUID активного маршрута. Передайте этот UUID команде `tunnel-send` с тем же файлом маршрута. Команда `tunnel-close` принимает конфигурацию первого ретранслятора и UUID; запрос проходит по туннелю, удаляет его состояние на каждом узле и возвращает подтверждение. Сообщение шифруется для адресата, который должен использовать постоянный каталог `state_dir`. Ретрансляторы видят маршрут, размеры и время передачи, но не открытый текст.

## Настройки и результаты

Каждый JSON в `configs/` задаёт адрес, порт, тайм-аут, максимальный размер кадра, лимит соединений и каталог состояния. Не используйте один `state_dir` для разных логических узлов. Сценарии помещают журналы и промежуточные файлы в новый каталог `results/<scenario>.*`.

Текущая реализация не предоставляет сетевое перестроение туннеля, передачу файлов, параллельный lookup до `ALPHA` запросов, постоянное DHT-хранилище, TLS 1.3, полноценный стенд на 21 узел или итоговые измерения. Поэтому успешный быстрый запуск не подтверждает завершение этих требований; актуальная таблица статуса дана в `docs/TRACEABILITY.md`.

