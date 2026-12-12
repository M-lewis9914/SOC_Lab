FROM python:3.12-slim
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends openssh-client sshpass && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10002 responder
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
USER responder
RUN ansible-galaxy collection install ansible.windows community.windows ansible.posix
COPY app.py .
ENV PYTHONUNBUFFERED=1
EXPOSE 9000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:9000/health')"
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "9000"]
