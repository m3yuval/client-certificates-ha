FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN python -m pip install --no-cache-dir --only-binary=:all: -r /app/requirements.txt
COPY pki.py web.py alerts.py link_setup.py presentation.py audit.py /app/client_certificates_ha/
EXPOSE 8099
CMD ["python", "-m", "client_certificates_ha.web"]
