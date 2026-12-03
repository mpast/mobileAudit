#!/bin/sh
python manage.py makemigrations
python manage.py migrate
python manage.py loaddata data
python manage.py update_malware
python manage.py collectstatic --noinput
uwsgi --http 0.0.0.0:8000 --http-timeout 500 --enable-threads --processes 2 --threads 1 --module app.config.wsgi
