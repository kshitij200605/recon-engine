FROM python:3.12-slim
RUN pip install --no-cache-dir wapiti3==3.3.8 && useradd --create-home scanner
COPY server.py /srv/server.py
USER scanner
EXPOSE 8090
CMD ["python", "/srv/server.py"]
