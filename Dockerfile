FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping iproute2 libpcap0.8 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY pyproject.toml README.md ./
COPY ipco ./ipco
RUN pip install --no-cache-dir .
ENV IPCO_VERI=/veri
VOLUME /veri
EXPOSE 8080
CMD ["ipco", "web", "--host", "0.0.0.0", "--port", "8080"]
