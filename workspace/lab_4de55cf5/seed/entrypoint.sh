#!/bin/bash
set -e

if [ ! -f /var/www/html/wp-config.php ]; then
  wp config create \
    --allow-root \
    --path=/var/www/html \
    --dbname="$WORDPRESS_DB_NAME" \
    --dbuser="$WORDPRESS_DB_USER" \
    --dbpass="$WORDPRESS_DB_PASSWORD" \
    --dbhost="$WORDPRESS_DB_HOST"
fi

until wp db check --allow-root --path=/var/www/html >/dev/null 2>&1; do
  sleep 2
done

if ! wp core is-installed --allow-root --path=/var/www/html >/dev/null 2>&1; then
  wp core install \
    --allow-root \
    --path=/var/www/html \
    --url="$WP_URL" \
    --title="$WP_TITLE" \
    --admin_user="$WP_ADMIN_USER" \
    --admin_password="$WP_ADMIN_PASS" \
    --admin_email="$WP_ADMIN_EMAIL"
fi

wp plugin activate highlight-and-share --allow-root --path=/var/www/html || true
wp theme activate labtheme --allow-root --path=/var/www/html || true

exec docker-entrypoint.sh "$@"
