FROM python:3.12.8-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN useradd --system --uid 10001 --no-create-home parser \
&& mkdir -p /data \
&& chown -R parser:parser /data
WORKDIR /app
COPY requirements.txt ./.
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py ./.
ENV DATA_DIR=/data LINK_CACHE_FILE=/data/link_cache.json VULLIST_DIR=/vullist
USER parser
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3).status==200 else 1)"
CMD ["uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8000"]
