# Защищённая оверлейная сеть

Проверка замечаний к версии RC2 описана в [протоколе испытаний](REVIEW.md). Исходные данные находятся в [evidence/review](evidence/review). Предыдущие отчёты и старые таблицы результатов относятся к другим версиям.

## Проверка без сборки

Из корня репозитория запустите `python3 scripts/audit_review.py`. Нужен Python 3.10 или новее. Скрипт проверяет контрольные суммы, конфигурации, цепочки поиска, записи DHT и порядок событий после остановки ретранслятора.

## Новый запуск на Ubuntu 24.04 или в WSL

```bash
sudo apt-get update
sudo apt-get install -y cmake g++ libboost-dev nlohmann-json3-dev libssl-dev python3
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j2
ctest --test-dir build --output-on-failure
python3 -m unittest discover -s tests -p 'test_*.py'
python3 scripts/pool_demo.py "results/show-$(date +%s)" --interactive
```

Дождитесь первого подтверждения и выберите номер ретранслятора от 1 до 3. Стенд остановит этот процесс. Следите за событиями `DEGRADED`, `SWITCHED`, `BUILDING`, `ACTIVE`. Следующая отправка происходит после восстановления. В `events.jsonl` остаются время, адресуемые узлы и идентификаторы туннелей. Проверьте два доставленных сообщения в `history.jsonl`.

## Новый опыт DHT

```bash
out="results/lookup-$(date +%s)"
python3 scripts/run_scale_experiment.py --nodes 20 --lookups 30 --repetitions 5 --output "$out"
python3 scripts/audit_lookups.py "$out"
bash scripts/dht_demo.sh build/overlay_node
```

Каталоги запусков в `results/` содержат приватное состояние. Для публикации выбирайте только открытые экспериментальные данные. Встроенный ручной стенд `python3 scripts/live.py` использует заранее указанные резервные адреса. Его команда `fail` проверяет отправку через резерв по запросу. Для проверки автоматического восстановления используйте `pool_demo.py`.
