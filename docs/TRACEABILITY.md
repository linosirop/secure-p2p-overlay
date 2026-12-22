> Архив RC2. Приведённые ниже команды и результаты устарели. Для текущей версии используйте [инструкцию](../README.md) и [проверки](../CHECKLIST.md).

# Матрица требований и подтверждений

Матрица связывает требование с кодом, автоматической проверкой и сохраняемым артефактом. Статус «частично» используется, когда механизм есть, но ещё требуется отдельное сетевое доказательство или документ защиты.

| Требование ТЗ | Реализация | Проверка и артефакт | Статус |
|---|---|---|---|
| Кадры, TCP и ограничения длины | `src/protocol.cpp`, `src/transport.cpp` | `tests/protocol_tests.cpp`, `scripts/demo.sh`, CTest `tcp_demo` | Выполнено |
| Постоянная identity и NodeID | `src/identity.*` | `tests/identity_tests.cpp`, state directory без ключей в журналах | Выполнено |
| XOR, k-bucket и LRU-проверка | `src/distance.hpp`, `src/routing.*`, `src/node.cpp` | unit-тесты, сетевой `PING` старого контакта, `routing-state.json` | Выполнено после сетевого прогона |
| Итеративный lookup | `src/node.cpp` | CTest, `scripts/run_scale_experiment.py`, CSV с RPC и раундами, JSONL-трассы | Выполнено после CI-прогона |
| Невырожденность DHT | `src/node.cpp`, `scripts/run_scale_experiment.py` | Снимки всех 256 bucket и автоматическая проверка 80% таблиц | Выполнено после CI-прогона |
| Подписанные NodeRecord | `src/records.*`, `src/dht_rpc.*` | `tests/records_tests.cpp`, `scripts/dht_demo.sh` | Выполнено |
| Репликация и отказ хранителя | `src/node.cpp`, `scripts/dht_demo.sh` | Лог трёх выбранных реплик, остановка одной реплики, `FIND_VALUE` после отказа | Выполнено после CI-прогона |
| Работа после отказа bootstrap | `scripts/dht_demo.sh` | `FIND_NODE` и `FIND_VALUE` через оставшийся узел | Выполнено после CI-прогона |
| Отказ кандидата lookup | `scripts/dht_candidate_failure_demo.sh` | Недоступный контакт удаляется из пула, lookup завершается | Выполнено после CI-прогона |
| TTL и защита от отката | `src/records.cpp` | `tests/records_tests.cpp` | Выполнено |
| Republish владельцем | — | — | Не выполнено, расширение требует отдельного фонового цикла |
| Защищённая сессия продвинутого уровня | `src/security.*` | `tests/security_tests.cpp`, сетевые RPC проходят через AKE, проверены подмена handshake, ciphertext и replay между сессиями | Выполнено для выбранного AKE уровня |
| Туннель и end-to-end доставка | `src/tunnel.*`, `src/node.cpp` | `tests/tunnel_tests.cpp`, `scripts/tunnel_demo.sh`, логи хопов | Выполнено |
| Восстановление после отказа ретранслятора | `src/node.cpp`, `scripts/tunnel_demo.sh` | Пять CI-прогонов с резервным маршрутом | Выполнено после CI-прогона |
| Pcap без открытого текста | `scripts/capture_tunnel_evidence.sh` | `loopback.pcap` в CI artifact, автоматический поиск прикладной строки | Выполнено после CI-прогона |
| 30 передач сообщений | `scripts/message_experiment.py` | `observations.csv`, `traces.jsonl`, `manifest.json`, анализатор | Выполнено после CI-прогона |
| Передача файлов | — | — | Не выполнено, желательное расширение |
| Масштаб N=12, star/ring, 5×30 lookup | `scripts/run_scale_experiment.py` | Снимки bucket, CSV, traces и manifest в CI artifact | Выполнено после CI-прогона |
| Ограниченный underlay, netem, tree/multi-seed | — | — | Не выполнено, дополнительные сценарии |
| Пользовательская документация | `README.md`, `USERGUIDE.md`, `ARCHITECTURE.md`, `PROTOCOL.md` | Чистая сборка и команды запуска в CI | Выполнено после CI-прогона |
| Пояснительная записка и защита | `docs/REPORT_DRAFT.md`, `docs/PRESENTATION_OUTLINE.md` | Версия отчёта и 12-слайдовый материал привязаны к коммиту c592676; требуется оформление под шаблон вуза | Частично выполнено |

## Границы текущей версии

Прототип использует loopback на одном компьютере. Он не подтверждает поведение при сетевом разделении, потере пакетов, NAT или отказе физической машины. Учебный AKE не является заменой TLS 1.3 и не доказывает анонимность. Файловая передача, фоновый мониторинг туннеля и автоматический republish остаются отдельными расширениями.
