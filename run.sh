#!/bin/bash
# runner: keep the bio bot alive until the job window ends.
# Same pattern as the FF like bot: each bot.py incarnation is capped at
# 5400s and restarted after 10s, inside a ~5h42m window that stays under
# the 6h GitHub Actions job limit (the workflow job timeout is 355m and
# the Redispatch step chains the next run).
END=$(( $(date +%s) + 20500 ))  # ~5h42m, under the 6h Actions limit

while [ $(date +%s) -lt $END ]; do
  timeout 5400 python3 -u bot.py
  echo "bot exited, restarting in 10s..."
  sleep 10
done
