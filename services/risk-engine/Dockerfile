# build context: repository root (needs libs/twcommon)
FROM python:3.12-slim
WORKDIR /srv
RUN pip install --no-cache-dir fastapi==0.115.6 "uvicorn[standard]==0.34.0" httpx==0.28.1 redis==5.2.1
COPY libs/twcommon /opt/twcommon
RUN pip install --no-cache-dir /opt/twcommon
COPY services/risk-engine/app ./app
EXPOSE 8000
HEALTHCHECK --interval=5s --retries=20 CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/healthz')"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
