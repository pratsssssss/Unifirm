# Dashboard in a container: Python + the pinned packages + the Docker CLI (it starts run.sh, which starts unifirm:1.0).
# Use ./start_docker.sh (mounts the code at the same path as on the host and the host's Docker socket).
# The packages come from wheels/ (shipped), so building this image needs only the two base images.
FROM python:3.12-slim
COPY --from=docker:27-cli /usr/local/bin/docker /usr/local/bin/docker
COPY backend/requirements.txt /tmp/requirements.txt
COPY wheels /tmp/wheels
RUN pip install --no-cache-dir --no-index --find-links /tmp/wheels -r /tmp/requirements.txt && rm -rf /tmp/requirements.txt /tmp/wheels
ENV PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
EXPOSE 8000
