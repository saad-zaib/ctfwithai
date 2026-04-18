FROM python:3.9-slim
WORKDIR /app
COPY flag.txt /flag.txt
COPY . /app
RUN pip install flask
EXPOSE 3000
CMD ["python", "app.py"]