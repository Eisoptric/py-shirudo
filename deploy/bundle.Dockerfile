# An image that carries depend-shirudo's target side as a bundle: the package and a
# sitecustomize.py. Two ways to use it.
#
#   In another Dockerfile, to add depend-shirudo to an image:
#       COPY --from=depend-shirudo-bundle /depend-shirudo /opt/depend-shirudo
#       ENV PYTHONPATH=/opt/depend-shirudo
#
#   As an init container, to add it to an image you do not rebuild: it copies
#   the bundle into a shared volume and exits (see kubernetes.yaml and
#   docker-compose.yml).
#
# Build from the repository root:
#   docker build -f deploy/bundle.Dockerfile -t depend-shirudo-bundle .
FROM python:3.12-slim AS build
COPY spec /src/spec
COPY target /src/target
RUN pip install --no-cache-dir --disable-pip-version-check /src/spec /src/target && depend-shirudo bundle --out /bundle

FROM busybox:stable
COPY --from=build /bundle /depend-shirudo
CMD ["sh", "-c", "cp -a /depend-shirudo/. /out/ && echo 'depend-shirudo bundle copied to /out'"]
