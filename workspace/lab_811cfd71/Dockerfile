FROM python:3.9-slim
WORKDIR /app
COPY app.py .
RUN pip install flask
RUN echo "CTF{CMDI_C0010207}" > /flag.txt
EXPOSE 3000
CMD ["flask", "run", "--host=0.0.0.0"]