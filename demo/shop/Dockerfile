# The target host: the Corner Shop and, next to it, pyshirudo's target side.
# Build from the repository root:  docker build -f demo/shop/Dockerfile -t pyshirudo-shop .
FROM python:3.12-slim
WORKDIR /app
# Every dependency, direct and transitive, at an exact version and with its
# hashes: pip refuses anything the lock does not name. requirements.in is
# what was asked for; scripts/lock-demo.sh compiles it into the lock.
COPY demo/shop/requirements.lock .
RUN pip install --no-cache-dir --disable-pip-version-check --require-hashes -r requirements.lock
# pyshirudo, target side only. Installing it is all there is to do: the rest is environment.
# (From an index this is `pip install pyshirudo`; from this repository the
# shared formats it depends on are installed from their directory too.)
COPY spec /opt/pyshirudo/spec
COPY target /opt/pyshirudo/target
RUN pip install --no-cache-dir --disable-pip-version-check /opt/pyshirudo/spec /opt/pyshirudo/target \
 && rm -rf /opt/pyshirudo
COPY demo/shop/shop ./shop
ENV SHOP_DATA=/tmp/shop PYTHONDONTWRITEBYTECODE=1
USER 65534:65534
EXPOSE 8770
CMD ["python", "-m", "uvicorn", "shop.main:app", "--host", "0.0.0.0", "--port", "8770", "--log-level", "warning"]
