# NetScope for the demo and for capture files. See "With Docker" in README.md.
# Both images are official and pinned, so the same recipe gives the same result.
FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS build
COPY --from=uv /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/app
WORKDIR /source
# The packages change rarely, so they get a layer of their own.
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project
COPY README.md LICENSE ./
COPY backend/netscope backend/netscope
COPY frontend frontend
RUN uv sync --locked --no-dev --no-editable

FROM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
# TShark only reads saved files here. It gets no rights to capture.
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tshark \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --no-create-home netscope \
    && install -d -o netscope -g netscope -m 700 /data
COPY --from=build /app /app
ENV PATH=/app/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER netscope
WORKDIR /tmp
VOLUME /data
EXPOSE 8737
STOPSIGNAL SIGINT
ENTRYPOINT ["netscope", "--no-browser", "--data-dir", "/data"]
CMD ["--in-container"]
