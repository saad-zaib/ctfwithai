FROM php:8.2-apache
RUN docker-php-ext-install mysqli
COPY src/ /var/www/html/
COPY wait-for-db.sh /usr/local/bin/wait-for-db.sh
RUN chmod +x /usr/local/bin/wait-for-db.sh
ENTRYPOINT ["/usr/local/bin/wait-for-db.sh"]
CMD ["apache2-foreground"]