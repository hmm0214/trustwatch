DC := docker compose

.PHONY: env up down reset ps logs test opa-test unit audit obs obs-down psql

env:
	@test -f .env || cp .env.example .env

up: env
	$(DC) up -d --build --wait

down:
	$(DC) --profile obs down

reset: env          ## wipe all state (DB, logs) and rebuild from scratch
	$(DC) down -v --remove-orphans
	$(DC) up -d --build --wait

ps:
	$(DC) ps

logs:
	$(DC) logs -f --tail=100

opa-test:
	docker run --rm -v $(PWD)/deploy/opa/bundle:/bundle:ro openpolicyagent/opa:$$(grep OPA_VERSION .env | cut -d= -f2) test /bundle -v

unit:
	$(DC) run --rm --no-deps tester pytest -q services/ads/tests

test: env opa-test
	$(DC) run --rm tester pytest -v tests --ignore=tests/logic

audit:              ## tail the decision audit (ADS) and PEP access log
	$(DC) exec pep tail -f /var/log/trustwatch/ads-decisions.jsonl /var/log/trustwatch/pep-access.jsonl

obs: env            ## Prometheus + Grafana (http://<vm>:3000, admin / GF_ADMIN_PASSWORD)
	$(DC) --profile obs up -d --wait prometheus grafana

obs-down:
	$(DC) --profile obs stop prometheus grafana

psql:               ## SQL shell on the audit database
	$(DC) exec postgres psql -U keycloak -d trustwatch
