#!/bin/bash
cd "$(dirname "$0")"
echo "Starting CanaryCat v5.1 on http://127.0.0.1:4891 ..."
(sleep 1 && open "http://127.0.0.1:4891") &
node ./src/cli/index.mjs start --port 4891
