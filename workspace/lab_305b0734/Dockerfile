FROM composer:2 AS composer_stage

FROM php:8.1-cli

WORKDIR /app

RUN apt-get update && apt-get install -y \
    git \
    unzip \
    libsqlite3-dev \
    sqlite3 \
    && docker-php-ext-install pdo pdo_sqlite \
    && rm -rf /var/lib/apt/lists/*

COPY --from=composer_stage /usr/bin/composer /usr/bin/composer

RUN composer config -g audit.block-insecure false && composer create-project laravel/laravel . "^9.0" --no-interaction

RUN php artisan key:generate

COPY app/Http/Controllers/CardController.php /app/app/Http/Controllers/CardController.php
COPY routes/web.php /app/routes/web.php
COPY resources/views/create.blade.php /app/resources/views/create.blade.php
COPY resources/views/preview.blade.php /app/resources/views/preview.blade.php
COPY .env /app/.env

RUN touch /app/database/database.sqlite
RUN sed -i 's/^DB_CONNECTION=.*/DB_CONNECTION=sqlite/' /app/.env \
    && sed -i 's|^DB_DATABASE=.*|DB_DATABASE=/app/database/database.sqlite|' /app/.env

EXPOSE 3000

CMD ["php", "artisan", "serve", "--host=0.0.0.0", "--port=3000"]
