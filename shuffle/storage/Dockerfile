FROM python:3.12.12-slim
WORKDIR /app
COPY responder.py .
RUN mkdir -p /data && chown 10001:10001 /data
RUN python -m pip install --no-cache-dir boto3==1.42.0
USER 10001:10001
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
EXPOSE 9080
CMD ["python", "responder.py"]
