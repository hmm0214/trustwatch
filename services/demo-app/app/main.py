"""Demo enterprise resource (NIST: Enterprise Resource).

Lives only on the internal Docker network; every request reaches it through
the PEP. It trusts the X-TW-User header set by the PEP and nothing else.
All data is fake.
"""
from fastapi import FastAPI, Request

app = FastAPI(title="TrustWatch demo resources")


def who(req: Request) -> str | None:
    return req.headers.get("x-tw-user")


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.get("/api/public/info")
def public_info(req: Request):
    return {"resource": "public", "sensitivity": 0, "user": who(req),
            "data": "TrustWatch Corp — opening hours 08:00–17:00"}


@app.get("/api/internal/docs")
def internal_docs(req: Request):
    return {"resource": "internal", "sensitivity": 1, "user": who(req),
            "data": [{"id": 1, "title": "Onboarding handbook"}, {"id": 2, "title": "IT policy"}]}


@app.get("/api/sensitive/payroll")
def payroll(req: Request):
    return {"resource": "sensitive", "sensitivity": 2, "user": who(req),
            "data": [{"employee": "alice", "salary": 1000}, {"employee": "bob", "salary": 1500}]}


@app.get("/api/admin/users")
def admin_users(req: Request):
    return {"resource": "admin", "sensitivity": 3, "user": who(req),
            "data": ["alice", "bob", "carol"]}


@app.post("/api/admin/users/{name}/disable")
def admin_disable(name: str, req: Request):
    return {"resource": "admin", "sensitivity": 3, "user": who(req), "disabled": name}
