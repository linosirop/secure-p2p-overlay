# Паспорт реализации

Тема работы — защищённая оверлейная сеть передачи данных на основе пиринговых протоколов. Целевой уровень продвинутый. Учебный стенд на одном компьютере с 20 отдельными процессами.

| Параметр | Значение | Где в коде или данных |
|---|---|---|
| Версия | release tag coursework-2026-final, хеш в REVISION архива или git rev-parse HEAD | Манифесты первичных данных хранят хеш испытуемой сборки. |
| Среда | Ubuntu 24.04, WSL 2, ядро 6.6.114.1, loopback | evidence/final/lab/manifest.json |
| Стек | C++20, Boost.Asio, OpenSSL, nlohmann/json, Python 3, CMake | CMakeLists.txt, scripts |
| Настройки | N=20, k=4, α=3, R=3, 10 с для экспериментального RPC | src/node.cpp load_config, scripts/run_scale_experiment.py, USERGUIDE.md |
| Сериализация | JSON для служебных структур и двоичный формат для данных | src/dht_rpc.cpp, src/tunnel.cpp, scripts/compare_formats.cpp |
| NodeID | SHA-256 открытого ключа Ed25519 в DER SubjectPublicKeyInfo | src/identity.cpp Identity::id_from_public_key |
| Канал | Учебный AKE с эфемерными X25519, Ed25519, HKDF-SHA-256 и ChaCha20-Poly1305 | src/security.cpp accept_client_hello, finish_client_handshake |
| Ожидаемый ID | Клиент проверяет известный ID, сервер сверяет предъявленные ключи с вычисленным ID | src/security.cpp, src/node.cpp find_node_rpc, bind_destination |
| Replay | Порядковый номер кадра, новые сеансы, пара инициатора и ID сообщения в истории приёма за час | src/security.cpp unprotect_frame, src/node.cpp NodeState и serve_client |
| Условие остановки | Цель ответила, очередь исчерпана или 64 раунда | src/node.cpp search_nodes |
| Ретрансляторы | Три маршрута по три узла. Информация из DHT, рейтинг или перестановка по seed | src/node.cpp run_pool, evidence/final/lab/profiles.jsonl |
| Отказ | Один неуспех по умолчанию. В опытах SIGKILL интервал 300 мс, в сетевом опыте 10 с | heartbeat_ms, failure_threshold, src/tunnel.cpp TunnelLifecycle |
| TTL и обслуживание | 180 с и 60 с по умолчанию. Период публикации ограничен половиной TTL | src/node.cpp maintain, evidence/final/lab/maintenance.log |
| Файлы | До 8 МиБ, блок 48 КиБ, SHA-256, тайм-аут 60 с | src/file_transfer.hpp, tests/file_tests.cpp |
| Сетевая лаборатория | netem delay 3ms, отдельный опыт loss 0.5%, профильная задержка 4 мс, изоляция одного порта | scripts/network_lab.py, evidence/final/lab/events.jsonl |

## Разделение серий

- 48daca7 — измерения сходимости и lookup на четырёх схемах, файловые эксперименты, стратегии и netem. В каталоге four сохранены 20 манифестов. В lab указаны параметры ядра и хеш исполняемого файла.
- 98df592 — повторные отключения хранителей и ретрансляторов после разделения очереди FIND_VALUE и постоянных k-bucket. Сохранились пять независимых серий для каждого вида отказа.
- 08ac0fe — добавлена проверка файлов и пройдены 13 тестов CTest. 6a733e8 — проверка срока действия по часам Unix и все 16 изменений из памятки.
- 17e57d1 — отдельное воспроизведение полного цикла из чистого клона. Каталог evidence/clean относится к нему. Разные серии не объединены при расчёте статистики записки.

Подробные записи более ранних проб находятся в evidence/review и evidence/final/development. Примеры неуспеха важны при анализе причин. В частности, сервер после перезапуска должен снова присоединиться, а истечение записи необходимо проверять по часам Unix. Старые экспериментальные данные RC2 не входят в таблицы итоговой записки.
