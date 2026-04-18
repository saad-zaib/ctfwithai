FROM python:3.10-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY app.py .
RUN echo "CTF{CMDI_9AE01A2C}" > /flag.txt
EXPOSE 3000
CMD ["python", "app.py"]