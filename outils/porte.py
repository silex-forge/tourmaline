#!/usr/bin/env python3
"""Porte de qualité de Tourmaline, réglée par `porte.toml`.

Étapes, toutes obligatoires :
  1. format (`cargo fmt --check`) ;
  2. dépendances : tout l'arbre construit (normal et de construction, pour
     l'hôte et pour la cible nue) n'a que des crates de l'espace de travail ou de la liste
     `[dependances]` de `porte.toml`, chacune à sa version exacte ; aucun
     nom en `-sys` ; un script de construction seulement pour les crates de
     `scripts_permis` (relus : aucun C) ;
  3. en-têtes : `#![forbid(unsafe_code)]` et `#![no_std]` en tête de chaque
     bibliothèque ;
  4. clippy `-D warnings`, toutes cibles, toutes fonctionnalités ;
  5. chaque bibliothèque construite seule pour la cible sans `std` ;
  6. essais, puis documentation (avertissements refusés).

Usage : porte.py [--config porte.toml]
"""
import argparse
import json
import os
import pathlib
import subprocess
import sys
import tomllib

ROOT = pathlib.Path.cwd()


def step(text):
    print(f"\n== {text}", flush=True)


def fail(text):
    print(f"ÉCHEC : {text}", file=sys.stderr, flush=True)
    sys.exit(1)


def run(arguments, env=None, capture=False):
    done = subprocess.run(arguments, env=env, text=True,
                          stdout=subprocess.PIPE if capture else None)
    if done.returncode != 0:
        fail(f"{' '.join(arguments)} (code {done.returncode})")
    return done.stdout


def tree(targets):
    """(nom, version) de chaque crate de l'arbre construit pour `targets`."""
    out = ""
    for target in targets:
        out += run(["cargo", "tree", "-q", "--locked", "--workspace", "--all-features",
                    "-e", "normal,build", "--target", target, "--prefix", "none",
                    "--format", "{p}"], capture=True)
    found = set()
    for line in out.splitlines():
        parts = line.replace(" (*)", "").split()
        if len(parts) >= 2:
            found.add((parts[0], parts[1].lstrip("v")))
    if not found:
        fail("cargo tree n'a rien listé")
    return found


def check_dependencies(config, members):
    allowed = config.get("dependances", {})
    scripts = set(config.get("porte", {}).get("scripts_permis", []))
    meta = json.loads(run(["cargo", "metadata", "--format-version", "1", "--locked"],
                          capture=True))
    by_name = {}
    for package in meta["packages"]:
        by_name.setdefault(package["name"], []).append(package)
    porte = config.get("porte", {})
    targets = [porte.get("cible_hote", "x86_64-unknown-linux-gnu"),
               porte.get("cible_sans_std", "x86_64-unknown-none")]
    for name, version in sorted(tree(targets)):
        if name.endswith("-sys"):
            fail(f"crate -sys interdite : {name}")
        if name in members:
            continue
        if allowed.get(name) != version:
            fail(f"dépendance hors de porte.toml : {name} {version}")
        for package in by_name.get(name, []):
            build = any("custom-build" in t["kind"] for t in package["targets"])
            if build and name not in scripts:
                fail(f"script de construction non relu : {name}")
    print(f"{len(allowed)} dépendances tierces permises, arbre conforme")


def check_headers(packages):
    for package in packages:
        lib = next((t for t in package["targets"] if "lib" in t["kind"]), None)
        if lib is None:
            continue
        lines = pathlib.Path(lib["src_path"]).read_text().splitlines()
        for attribute in ("#![forbid(unsafe_code)]", "#![no_std]"):
            if attribute not in lines:
                fail(f"{package['name']} : {attribute} manque en tête de {lib['src_path']}")


def main():
    parser = argparse.ArgumentParser(description="Porte de qualité de Tourmaline")
    parser.add_argument("--config", default="porte.toml")
    args = parser.parse_args()
    with open(ROOT / args.config, "rb") as file:
        config = tomllib.load(file)
    porte = config.get("porte", {})
    meta = json.loads(run(["cargo", "metadata", "--format-version", "1", "--no-deps",
                           "--locked"], capture=True))
    members = set(meta["workspace_members"])
    packages = [p for p in meta["packages"] if p["id"] in members]
    names = {p["name"] for p in packages}

    step("format")
    run(["cargo", "fmt", "--all", "--", "--check"])
    step("dépendances")
    check_dependencies(config, names)
    step("en-têtes")
    check_headers(packages)
    step("clippy")
    run(["cargo", "clippy", "-q", "--locked", "--workspace", "--all-targets",
         "--all-features", "--", "-D", "warnings"])
    step("construction sans std")
    for name in sorted(names):
        run(["cargo", "build", "-q", "--locked", "-p", name,
             "--target", porte.get("cible_sans_std", "x86_64-unknown-none")])
    step("essais")
    run(["cargo", "test", "-q", "--locked", "--workspace", "--all-features"])
    step("documentation")
    run(["cargo", "doc", "-q", "--locked", "--workspace", "--all-features", "--no-deps"],
        env={**os.environ, "RUSTDOCFLAGS": "-D warnings"})
    step("porte : tout est vert")


if __name__ == "__main__":
    main()
