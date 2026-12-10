DC := docker compose

.PHONY: env up down reset ps logs test opa-test unit audit obs obs-down psql audit-demo demo \
        test-local lint e2 e3 e4 live-e2 perf

env:
	@test -f .env || cp .env.example .env

up: env
	bash -c '. scripts/lib-mode.sh && stack_up --build'

down:
	$(DC) --profile obs down

reset: env          ## wipe all state (DB, logs) and rebuild from scratch
	$(DC) down -v --remove-orphans
	bash -c '. scripts/lib-mode.sh && stack_up --build'

ps:
	$(DC) ps

logs:
	$(DC) logs -f --tail=100

opa-test:
	docker run --rm -v $(PWD)/deploy/opa/bundle:/bundle:ro openpolicyagent/opa:$$(grep OPA_VERSION .env | cut -d= -f2) test /bundle -v

unit:
	$(DC) run --rm --no-deps tester pytest -q services/ads/tests

test: env opa-test  ## E1 end-to-end tests (baseline mode A; a stack in mode B is switched back after)
	bash scripts/e1-test.sh

audit:              ## tail the decision audit (ADS) and PEP access log
	$(DC) exec pep tail -f /var/log/trustwatch/ads-decisions.jsonl /var/log/trustwatch/pep-access.jsonl

obs: env            ## Prometheus + Grafana (http://<vm>:3000, admin / GF_ADMIN_PASSWORD)
	$(DC) --profile obs up -d --wait prometheus grafana

obs-down:
	$(DC) --profile obs stop prometheus grafana

psql:               ## SQL shell on the audit database
	$(DC) exec postgres psql -U keycloak -d trustwatch

MINUTES ?= 15
audit-demo:         ## demo scene 4: ADS decisions joined with PEP responses (last MINUTES minutes)
	$(DC) exec -T postgres psql -U keycloak -d trustwatch -v minutes=$(MINUTES) -f - < scripts/audit-demo.sql

SCENARIOS ?= A2 B10 B1
demo:               ## demo: each scenario in mode A then mode B (make demo SCENARIOS="A2 B10 B1")
	scripts/demo.sh $(SCENARIOS)

# ---- No Docker needed (Linux or Windows Git Bash with uv; test-local also needs an OPA 1.x binary) ----
test-local:         ## unit + OPA + logic-level scenario tests (what CI runs)
	bash scripts/test-local.sh

lint:               ## ruff over every Python package (settings in ruff.toml)
	uvx ruff check .

EXP := uv run --with pyyaml --with fakeredis --with httpx --with redis python
e2:                 ## RQ1, logic level: modes A, B and B+
	$(EXP) experiments/run_e2.py

E3 ?= strategies
e3:                 ## RQ2/RQ3, logic level: make e3 E3=strategies|sweep|roc|ablation
	$(EXP) experiments/run_e3.py $(E3)

e4:                 ## missing heartbeat data, logic level
	$(EXP) experiments/run_e4.py

# ---- Live level (needs the running stack) ----
SEEDS ?= 5
live-e2:            ## E2 through Keycloak, the gateway and every service (MODES="A B B+")
	scripts/live-e2.sh $(SEEDS)

perf:               ## RQ3 latency and CPU/RAM: modes x strategies x load levels
	scripts/perf.sh
