#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p results
run=$(mktemp -d results/acceptance.XXXXXXXX)
echo "Run directory $run"
python3 -c 'import sys; sys.path.insert(0,"scripts"); from run_scale_experiment import revision; print(revision())' >"$run/revision.txt"
trap 'echo "Run stopped at line $LINENO. Inspect $run" >&2' ERR
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure | tee "$run/ct.log"
python3 -m unittest discover -s tests -p 'test_*.py' >"$run/units.log" 2>&1
python3 scripts/run_scale_experiment.py --nodes 20 --lookups 30 --repetitions 5 --output "$run/four"
python3 scripts/audit_lookups.py "$run/four"
for i in 1 2 3 4 5; do
    python3 scripts/pool_demo.py "$run/recovery-$i"
    mkdir "$run/keeper-$i"
    bash scripts/dht_demo.sh build/overlay_node >"$run/keeper-$i/run.log" 2>&1
    keeper=$(sed -n 's/^Logs: //p' "$run/keeper-$i/run.log")
    cp "$keeper"/*.log "$run/keeper-$i/"
done
bash scripts/run_lab.sh "$run/lab"
python3 scripts/defense_checks.py --port 24000 >"$run/defense.log" 2>&1
python3 scripts/verify_final.py "$run"
echo "Complete $run/summary.csv"
