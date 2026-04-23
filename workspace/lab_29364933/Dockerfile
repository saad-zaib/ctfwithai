FROM python:3.11-slim

WORKDIR /app
COPY requirements.txt /app/
RUN pip install --no-cache-dir -r requirements.txt

COPY . /app/
RUN python init_db.py

EXPOSE 3000
CMD ["python", "app.py"]
