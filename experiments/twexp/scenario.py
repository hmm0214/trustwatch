"""Scenario-as-data: YAML files in clients/simulator/scenarios/ describe attack
(A*) and benign (B*) sessions once; the same file is run by the logic-level
executor (sim.py, offline, deterministic) and by the live runner (through the
real PEP).

File layout
-----------
id: A2
name: Stolen session cookie/token used from another device
label: attack            # attack | benign
maps_to: [DC-2]          # approved-proposal scenario ids
description: ...
params:                  # sampled once per run from the run seed
  user:  {choice: [alice, bob]}
  zone:  {choice: [UNTRUSTED, REMOTE]}
  delay: {uniform: [30, 300]}
  n:     {randint: [3, 6]}
  top:   {map: [user, {alice: internal, bob: sensitive}]}   # derived from an earlier param
  ua:    Firefox/133      # constant
steps:                   # see sim.py for the step vocabulary
  - login: {as: s, user: $user}
  - agent: {device: "dev-${user}-laptop"}
  - request: {session: s, resource: internal, device: "dev-${user}-laptop"}
  - tick: $delay
  - attack_start: {}
  - request: {session: s, resource: sensitive, zone: $zone, forge_device: "dev-${user}-laptop",
              ua: curl/8.5, actor: attacker, objective: true}

Substitution: a string that is exactly "$name" becomes the (typed) value;
"${name}" inside a longer string is replaced textually.
"""
from __future__ import annotations

import random
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
SCENARIO_DIR = ROOT / "clients" / "simulator" / "scenarios"
_VAR = re.compile(r"\$\{(\w+)\}")
_WHOLE = re.compile(r"^\$(\w+)$")


@dataclass
class Scenario:
    id: str
    name: str
    label: str
    steps: list
    params: dict = field(default_factory=dict)
    maps_to: list = field(default_factory=list)
    description: str = ""
    path: Path | None = None

    @property
    def is_attack(self) -> bool:
        return self.label == "attack"


def load(path: Path) -> Scenario:
    d = yaml.safe_load(path.read_text(encoding="utf-8"))
    for k in ("id", "name", "label", "steps"):
        if k not in d:
            raise ValueError(f"{path.name}: missing '{k}'")
    if d["label"] not in ("attack", "benign"):
        raise ValueError(f"{path.name}: label must be attack|benign")
    return Scenario(id=d["id"], name=d["name"], label=d["label"], steps=d["steps"],
                    params=d.get("params") or {}, maps_to=d.get("maps_to") or [],
                    description=d.get("description", ""), path=path)


def load_all(directory: Path = SCENARIO_DIR, only: list[str] | None = None) -> list[Scenario]:
    out = [load(p) for p in sorted(directory.glob("*.yaml"))]
    if only:
        wanted = {x.upper() for x in only}
        out = [s for s in out if s.id.upper() in wanted
               or (s.label == "attack" and "ATTACKS" in wanted) or (s.label == "benign" and "BENIGN" in wanted)]
    ids = [s.id for s in out]
    if len(ids) != len(set(ids)):
        raise ValueError(f"duplicate scenario ids: {ids}")
    return out


def sample_params(spec: dict, rng: random.Random, fast: bool = False) -> dict:
    """fast=True (live runs): durations and counts take their lower bound, so a live
    pass stays short; choices are still drawn from the seed."""
    vals: dict[str, Any] = {}
    for name, v in spec.items():
        if isinstance(v, dict) and len(v) == 1:
            (kind, arg), = v.items()
            if kind == "choice":
                vals[name] = rng.choice(arg)
            elif kind == "uniform":
                vals[name] = arg[0] if fast else round(rng.uniform(*arg), 3)
            elif kind == "randint":
                vals[name] = arg[0] if fast else rng.randint(*arg)
            elif kind == "map":          # {map: [other_param, {value: result, ...}]}
                src, table = arg
                vals[name] = table[vals[src]]
            else:
                raise ValueError(f"param {name}: unknown sampler {kind}")
        else:
            vals[name] = v
    # derived values may reference earlier params
    return {k: substitute(v, vals) for k, v in vals.items()}


def substitute(obj, vals: dict):
    if isinstance(obj, str):
        m = _WHOLE.match(obj)
        if m and m.group(1) in vals:
            return vals[m.group(1)]
        return _VAR.sub(lambda mm: str(vals[mm.group(1)]), obj)
    if isinstance(obj, list):
        return [substitute(x, vals) for x in obj]
    if isinstance(obj, dict):
        return {k: substitute(v, vals) for k, v in obj.items()}
    return obj


def instantiate(sc: Scenario, seed: int, fast: bool = False,
                override: dict | None = None) -> tuple[dict, list]:
    """Concrete (params, steps) for one run. `override` fixes some params (E4 sweeps one
    duration); the others are still drawn from the seed, so runs stay paired."""
    rng = random.Random(f"{sc.id}:{seed}")
    params = sample_params(sc.params, rng, fast)
    for k, v in (override or {}).items():
        if k not in params:
            raise ValueError(f"{sc.id}: no param '{k}' to override")
        params[k] = v
    return params, substitute(sc.steps, params)
