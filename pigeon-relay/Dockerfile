# 密鸽中继服务端构建容器
# docker build -t pigeon-relay . && docker run -d -p 7347:7347 -v pigeon-data:/data --name pigeon-relay pigeon-relay
FROM rust:1-slim AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/pigeon-relay /usr/local/bin/pigeon-relay
VOLUME /data
EXPOSE 7347
ENV RUST_LOG=info
CMD ["pigeon-relay", "--port", "7347", "--data", "/data"]
