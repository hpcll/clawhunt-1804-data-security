FROM python:3.12-slim
WORKDIR /app
COPY app ./app
COPY scripts ./scripts
COPY tests ./tests
ENV PORT=8080
EXPOSE 8080
CMD ["python3", "-m", "app.main"]
