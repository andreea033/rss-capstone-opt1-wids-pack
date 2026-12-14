#!/usr/bin/env bash
# Put your surname in the sensor host name of every corpus line and in the docs.
# Usage: bash set_surname.sh popescu
set -euo pipefail
name="${1:-}"
if [[ ! "$name" =~ ^[a-z0-9-]+$ ]]; then
  echo "Usage: bash set_surname.sh <surname>   (lowercase letters, digits, '-')" >&2
  exit 1
fi
cd "$(dirname "$0")"
sed -i "s/widsensor-SURNAME/widsensor-$name/g" corpus/corpus.txt docs/DESIGN.md README.md
echo "Host name is now widsensor-$name in corpus/corpus.txt, docs/DESIGN.md and README.md"
grep -c "widsensor-$name" corpus/corpus.txt | xargs echo "corpus lines with the new host name:"
