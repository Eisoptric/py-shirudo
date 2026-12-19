# The red team by itself: the program, and a Docker client to start its
# containers with. Nothing of the operator or of a target is in here.
#
#   docker build -t pyshirudo-redteam redteam
FROM docker:27-cli AS docker

FROM python:3.12-slim
COPY --from=docker /usr/local/bin/docker /usr/local/bin/docker
COPY . /src
RUN pip install --no-cache-dir /src && rm -rf /src
ENTRYPOINT ["pyshirudo-redteam"]
