# Kestrel Parcels, the benchmark's own target (shop.py). Standard library only.
# The base is pinned by digest, as the other targets' images are: an answer
# key is about one build of an application.
ARG BASE=python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b
FROM ${BASE}
WORKDIR /srv
COPY shop.py /srv/shop.py
RUN useradd --system --no-create-home kestrel && mkdir /srv/labels && chown kestrel /srv/labels
USER kestrel
EXPOSE 8000
CMD ["python3", "/srv/shop.py"]
