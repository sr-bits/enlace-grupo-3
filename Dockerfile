FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml ./
COPY enlace ./enlace
RUN pip install --no-cache-dir . \
 && useradd --create-home --uid 1000 enlace \
 && mkdir -p /data && chown enlace /data
USER enlace
EXPOSE 8080 7000 9000
CMD ["python", "-m", "enlace.node"]
