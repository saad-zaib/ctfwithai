FROM wordpress:6.5.5-php8.2-apache

RUN sed -ri 's/Listen 80/Listen 3000/' /etc/apache2/ports.conf \
 && sed -ri 's/:80>/:3000>/g' /etc/apache2/sites-available/000-default.conf

COPY wordpress/wp-content /var/www/html/wp-content
COPY seed/entrypoint.sh /usr/local/bin/lab-entrypoint.sh
RUN chmod +x /usr/local/bin/lab-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/lab-entrypoint.sh"]
CMD ["apache2-foreground"]
