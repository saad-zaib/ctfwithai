FROM python:3.9-slim

RUN useradd -m appuser
WORKDIR /app
COPY . /app

# Create flag file with the flag
RUN echo "CTF{CMDI_6A1CF939}" > /flag.txt

# Install dependencies
RUN pip install flask

USER appuser

EXPOSE 3000
CMD ["python", "app.py"]