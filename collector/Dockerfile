FROM cgr.dev/chainguard/python@sha256:e4f5806c31dcca9ad007ed4a938c2631db164e0e8947a20e086607ca772c668f
USER 0:0
RUN ["/usr/bin/python", "-I", "-c", "import os; path='/var/lib/endpoint-collector'; os.mkdir(path, 0o700); os.chown(path, 65532, 65532)"]
WORKDIR /app/collector
COPY --chmod=0444 server.py journal.py ./
WORKDIR /app
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/bin/python", "-E", "-s", "-B", "-m", "collector.server"]
