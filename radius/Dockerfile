FROM freeradius/freeradius-server:latest-3.2

RUN apt-get update && apt-get install -y freeradius-rest && rm -rf /var/lib/apt/lists/*

COPY --chown=freerad:freerad mods-available/rest /etc/freeradius/mods-available/rest
COPY --chown=freerad:freerad sites-enabled/default /etc/freeradius/sites-enabled/default
COPY --chown=freerad:freerad clients.conf /etc/freeradius/clients.conf

# Gereksiz/çakışan modülleri ve siteleri kaldır
RUN rm -f /etc/freeradius/sites-enabled/inner-tunnel
RUN rm -f /etc/freeradius/mods-enabled/eap

# Satır sonlarını düzelt
RUN find /etc/freeradius/ -type f -exec sed -i 's/\r$//' {} +

# İzinleri set et
RUN chown -R freerad:freerad /etc/freeradius \
    && find /etc/freeradius/ -type f -exec chmod 640 {} + \
    && find /etc/freeradius/ -type d -exec chmod 750 {} +

RUN ln -sf /etc/freeradius/mods-available/rest /etc/freeradius/mods-enabled/rest