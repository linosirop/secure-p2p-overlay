# Паспорт реализации

| Параметр | Значение | Где в коде или данных |
|---|---|---|
| Версия стенда | defense-2026-rc1 · aad68227c8e308e9315c3313b9710c36339527e8 | git rev-parse HEAD, Actions № 99 |
| Уровень | Целевой продвинутый, реализация частичная. Стенд 12 процессов, дополнительный опыт 20 | scripts/live.py, scripts/run_scale_experiment.py |
| Настройки | k=4, ALPHA=3, R=3, RPC 2 с, 65536 байт | configs/node-a.json, src/node.cpp load_config |
| Стек | C++20, Boost.Asio, OpenSSL 3, nlohmann/json, Python 3 | CMakeLists.txt, scripts/live.py |
| Формат | Заголовок 24 байта, JSON в DHT, двоичные данные туннеля | src/protocol.hpp Kind, src/dht_rpc.cpp, src/tunnel.cpp |
| NodeID | SHA-256 от канонического DER открытого ключа Ed25519 | src/identity.cpp Identity::id_from_public_key |
| Канал | AKE, подписи Ed25519, X25519, HKDF-SHA-256, ChaCha20-Poly1305 | src/security.cpp accept_client_hello, finish_client_handshake |
| Привязка | При известном expected_peer сравнивается вычисленный ID. Первый seed без закреплённого ID | src/security.cpp finish_client_handshake, src/node.cpp lookup_node |
| Повторы | Строгий счётчик сессии. Пара инициатор и UUID в истории за час | src/security.cpp unprotect_frame, src/node.cpp NodeState, serve_client |
| Остановка | Нет неопрошенных кандидатов или 64 раунда. FIND_VALUE также при первой валидной записи | src/node.cpp lookup_node, lookup_value |
| Маршрут | Задан явно, от 3 до 16 разных ретрансляторов, резерв из конфигурации | src/node.cpp relay_paths, make_tunnel_route |
| Деградация | Первая ошибка отправки запускает одну попытку через резерв. Отдельного порога в конфиге нет | src/node.cpp send_tunnel_message |
| TTL | 180 с по умолчанию, 120–300 с. Автоматического republish нет | src/node.cpp publish_record, src/records.cpp make_node_record |
| Расширение | Восстановление кэша из message-history.jsonl | src/node.cpp NodeState |
| Данные | 5 × 30 поисков на схему, 30 сообщений | evidence/99, scripts/analyze_experiment.py |

Коммит с материалами следует за коммитом программы. Для запуска используется именно тег программы. Манифесты измерений содержат полный хэш.
