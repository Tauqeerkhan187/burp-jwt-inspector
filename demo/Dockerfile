# Deliberately vulnerable demo for burp-jwt-inspector. See README.md here.
# Start it with compose.yaml, which publishes the ports on 127.0.0.1 only.
FROM python:3.15-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app
COPY tiny_rsa.py jwt_core.py pages.py server.py ./
COPY keys/ keys/

# An unprivileged user that owns nothing in /app.
USER 65534:65534
EXPOSE 8000
HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=5 \
    CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"]

# Inside the container it has to listen on all interfaces so Docker can forward
# to it; that is the only case --allow-non-loopback is for.
ENTRYPOINT ["python3", "server.py", "--host", "0.0.0.0", "--port", "8000", "--allow-non-loopback"]
CMD ["--alg", "HS256", "--flaws", "all"]
