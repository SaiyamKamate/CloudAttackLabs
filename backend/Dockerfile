FROM python:3.12-slim

# The Docker CLI and its compose/buildx plugins only. The Docker daemon is the
# host's, reached through the mounted socket (see docker-compose.yml).
COPY --from=docker:29-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker:29-cli /usr/local/libexec/docker/cli-plugins /usr/local/libexec/docker/cli-plugins

WORKDIR /app
COPY requirements.txt requirements-aws.txt ./
RUN pip install --no-cache-dir -r requirements.txt
# The AWS IAM lab's SDK (boto3) only when asked for: docker-compose.aws.yml sets WITH_AWS=true.
# The default image has no AWS SDK at all, so it cannot make an AWS call whatever is configured.
ARG WITH_AWS=false
RUN case "$WITH_AWS" in \
      true) pip install --no-cache-dir -r requirements-aws.txt ;; \
      false) echo "AWS SDK not installed (WITH_AWS=false)" ;; \
      *) echo "WITH_AWS must be true or false" >&2; exit 1 ;; \
    esac
COPY alembic.ini .
COPY alembic alembic
COPY app app

# Runs as root so it can use the mounted Docker socket.
# Migrate, create the first admin if there are no users yet (CAL_ADMIN_*), then serve.
CMD ["sh", "-c", "alembic upgrade head && python -m app.auth.cli bootstrap && exec uvicorn app.main:app --host ${BACKEND_HOST:-127.0.0.1} --port ${BACKEND_PORT:-8000}"]
