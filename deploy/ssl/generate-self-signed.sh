#!/bin/bash
# Generates a self-signed SSL certificate for local / staging use.
# For production with a real domain, use Let's Encrypt (see below).

set -e

CERT_DIR="/etc/ssl/ctfwithai"
mkdir -p "$CERT_DIR"

openssl req -x509 -nodes -days 365 \
  -newkey rsa:2048 \
  -keyout "$CERT_DIR/key.pem" \
  -out    "$CERT_DIR/cert.pem" \
  -subj   "/C=US/ST=State/L=City/O=CTFWithAI/CN=localhost"

chmod 600 "$CERT_DIR/key.pem"
chmod 644 "$CERT_DIR/cert.pem"

echo ""
echo "Self-signed certificate written to $CERT_DIR"
echo "  cert: $CERT_DIR/cert.pem"
echo "  key:  $CERT_DIR/key.pem"
echo ""
echo "For production with a real domain, use Let's Encrypt instead:"
echo "  sudo apt install certbot"
echo "  sudo certbot certonly --standalone -d yourdomain.com"
echo "  sudo cp /etc/letsencrypt/live/yourdomain.com/fullchain.pem $CERT_DIR/cert.pem"
echo "  sudo cp /etc/letsencrypt/live/yourdomain.com/privkey.pem   $CERT_DIR/key.pem"
