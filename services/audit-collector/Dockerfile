FROM python:3.12-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
# run as an unprivileged user (uid 10001)
RUN groupadd --system --gid 10001 tw && useradd --system --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin tw
USER 10001
EXPOSE 9100
HEALTHCHECK --interval=10s --retries=12 CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:9100/metrics')"
CMD ["python", "-m", "app.main"]
