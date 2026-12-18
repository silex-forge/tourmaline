#!/usr/bin/env bash
# Porte de qualité de Tourmaline : format, dépendances, en-têtes, clippy,
# construction sans std, essais, documentation (détail en tête
# d'outils/porte.py, réglages dans porte.toml). Sur une machine partagée,
# lancer dans un cgroup à mémoire plafonnée.
set -euo pipefail
cd "$(dirname "$0")"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export RUST_TEST_THREADS="${RUST_TEST_THREADS:-2}"
exec python3 -I outils/porte.py "$@"
