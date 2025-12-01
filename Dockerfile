FROM python:3.9

WORKDIR /app
RUN pip install --no-cache-dir flask

COPY . /app

EXPOSE 5000
CMD ["python", "server.py"]