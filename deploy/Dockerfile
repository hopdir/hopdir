# hopdir-server: the coordinator and the embedded relay (README §5.7,
# ADR 0025). Build from the repository root:
#   docker build -f deploy/Dockerfile -t hopdir-server .

FROM rust:1.97-slim-bookworm AS build
WORKDIR /src
COPY . .
# The toolchain file also asks for the Windows and macOS targets; the
# image's compiler is enough here.
RUN rm -f rust-toolchain.toml
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p hopdir-coordinator --bin hopdir-server \
    && cp target/release/hopdir-server /hopdir-server

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --home-dir /data hopdir \
    && mkdir -p /data /etc/hopdir && chown hopdir /data
COPY --from=build /hopdir-server /usr/local/bin/hopdir-server
COPY deploy/hopdir-server.toml /etc/hopdir/hopdir-server.toml
USER hopdir
WORKDIR /data
ENV HOPDIR_CONFIG=/etc/hopdir/hopdir-server.toml \
    HOPDIR_DATABASE=sqlite:///data/hopdir.db
VOLUME /data
# 8080: API and web pages (plain HTTP, behind a TLS proxy).
# 3340: relay (plain HTTP, behind the same proxy).
EXPOSE 8080 3340
ENTRYPOINT ["hopdir-server"]
CMD ["run"]
