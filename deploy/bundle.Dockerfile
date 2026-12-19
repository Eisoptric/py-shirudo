# An image that carries pyshirudo's target side as a bundle: the package and a
# sitecustomize.py. Two ways to use it.
#
#   In another Dockerfile, to add pyshirudo to an image:
#       COPY --from=pyshirudo-bundle /pyshirudo /opt/pyshirudo
#       ENV PYTHONPATH=/opt/pyshirudo
#
#   As an init container, to add it to an image you do not rebuild: it copies
#   the bundle into a shared volume and exits (see kubernetes.yaml and
#   docker-compose.yml).
#
# Build from the repository root:
#   docker build -f deploy/bundle.Dockerfile -t pyshirudo-bundle .
FROM python:3.12-slim AS build
COPY spec /src/spec
COPY target /src/target
RUN pip install --no-cache-dir --disable-pip-version-check /src/spec /src/target && pyshirudo bundle --out /bundle

FROM busybox:stable
COPY --from=build /bundle /pyshirudo
CMD ["sh", "-c", "cp -a /pyshirudo/. /out/ && echo 'pyshirudo bundle copied to /out'"]
