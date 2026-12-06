FROM python:3.12-slim
WORKDIR /work
RUN pip install --no-cache-dir pytest==8.3.4 httpx==0.28.1 pyotp==2.9.0 pyjwt==2.10.1
COPY clients/twlib /opt/twlib
RUN pip install --no-cache-dir /opt/twlib
