# (不写 syntax 指令:那会强制去 Docker Hub 拉 dockerfile frontend,离线/受限网络下 build 直接挂。
#  本文件用到的 `RUN --mount=type=cache` 是 BuildKit 内置 frontend 就支持的,不需要它;
#  要 BuildKit(Docker 23 起是默认的构建器,baserust-stack 的 build.sh 也显式打开)。)

# ---- git 依赖的本地源码(可选)----
# 默认是空 stage:cargo 按 Cargo.toml 去 GitHub 拉 idm / content。
# baserust-stack 的 scripts/prod/build.sh 用 --build-context idm-src=<目录> / content-src=<目录> 换成
# 本地子模块的源码(提交号与 Cargo.lock 一致,它会先核对),构建时就不用连 GitHub。
FROM scratch AS idm-src
FROM scratch AS content-src

# ---- builder:编译 release 二进制 ----
FROM rust:1.100-bookworm AS builder
WORKDIR /app
# 可选:crates.io 镜像(BUILD_MIRROR=cn 时由 baserust-stack 的 scripts/prod/build.sh 传入;不传 = 官方源)。
ARG CARGO_MIRROR=
RUN if [ -n "$CARGO_MIRROR" ]; then \
      printf '[source.crates-io]\nreplace-with = "mirror"\n\n[source.mirror]\nregistry = "%s"\n' "$CARGO_MIRROR" > "$CARGO_HOME/config.toml"; \
    fi

# 给了本地源码就用 [patch] 把 git 依赖指过去(没给 = 目录为空,不写 patch)。
COPY --from=idm-src / /deps/idm/
COPY --from=content-src / /deps/content/
RUN if [ -f /deps/idm/Cargo.toml ]; then \
      printf '\n[patch."https://github.com/GGGLHHH/rust-idm"]\nidm = { path = "/deps/idm" }\n' >> "$CARGO_HOME/config.toml"; \
    fi \
 && if [ -f /deps/content/Cargo.toml ]; then \
      printf '\n[patch."https://github.com/GGGLHHH/rust-content"]\ncontent = { path = "/deps/content" }\n' >> "$CARGO_HOME/config.toml"; \
    fi

# 源码(sqlx 用运行时 query_as,build 不需要 DATABASE_URL / 在线 DB)。工作区两个 crate:主 crate + crates/core。
# seed.toml / mock.toml:进程内 seed/mock 用 include_str! 编译期嵌入,故 build 上下文需有它们(否则编译失败)。
# keys/:config.rs 用 include_str! 编译期嵌入 dev 密钥对(零配置启动的默认 JWT 钥),故 build 上下文需有它们。
# 只嵌入 dev 对(prod 钥永不入库、运行期经 JWT_*_KEY_FILE 挂卷);.dockerignore 只放行 keys/ 下的 dev 对。
COPY Cargo.toml Cargo.lock ./
COPY crates/core/Cargo.toml ./crates/core/Cargo.toml
COPY crates/core/src ./crates/core/src
COPY src ./src
COPY seed.toml mock.toml ./
COPY keys ./keys

# 可选:去符号(默认开)。设为空(--build-arg STRIP_SYMBOLS=)则保留符号,panic 回溯带函数名。
ARG STRIP_SYMBOLS=1

# 编译。下载的 crate 和 target/ 放在 BuildKit 的缓存挂载里,不进镜像层:Cargo.toml / Cargo.lock 一变
# (升一个依赖、改一行 lint 配置都算)只重编变了的那几个 crate,而不是把全部依赖按 release 从头编一遍。
#   - id 带项目前缀:缓存按 id 在这台机器的所有构建之间共用,不写 id 就是按路径(/app/target)共用,会和别的项目混在一起;
#   - sharing=locked:同一时间只让一个构建用,两个 cargo 同时写一个 target/ 会互相踩;
#   - 先 touch 全部本地源码:cargo 靠「源码比上次的产物新不新」判断要不要重编,而 target/ 是跨构建留下来的 ——
#     换分支、从派生项目构建时,源码文件的修改时间可能比缓存里的产物还早,不 touch 就会拿上一棵源码树的产物来用。
#     touch 之后工作区的 crate(和 /deps 下的本地依赖)每次都重编,第三方依赖按版本复用,不受影响;
#   - 产物拷到 /out:缓存挂载里的东西不在镜像层里,后面的 stage COPY 不到。
# 清缓存:docker builder prune --filter type=exec.cachemount
RUN --mount=type=cache,id=baserust-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=baserust-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=baserust-target,target=/app/target,sharing=locked \
    find src crates /deps -name '*.rs' -exec touch {} + \
 && cargo build --release \
 && mkdir -p /out /symbols \
 && cp target/release/baserust target/release/idm target/release/rebuild_search /symbols/ \
 && cp /symbols/baserust /symbols/idm /symbols/rebuild_search /out/ \
 && if [ -n "$STRIP_SYMBOLS" ]; then strip --strip-all /out/baserust /out/idm /out/rebuild_search; fi

# ---- symbols:带符号的二进制(未 strip),按版本归档,不进运行镜像 ----
# docker build --target symbols --output type=local,dest=<目录> . 导出。
# 运行镜像里的二进制默认已 strip;要把 panic 回溯的地址还原成函数名,用同一次构建这里导出的带符号副本。
FROM scratch AS symbols
COPY --from=builder /symbols/ /

# ---- sqlx:仅用来产出 sqlx-cli 二进制(构建期 stage,不进任何运行镜像)----
FROM rust:1.100-bookworm AS sqlx
# 可选:crates.io 镜像(BUILD_MIRROR=cn 时由 baserust-stack 的 scripts/prod/build.sh 传入;不传 = 官方源)。
ARG CARGO_MIRROR=
RUN if [ -n "$CARGO_MIRROR" ]; then \
      printf '[source.crates-io]\nreplace-with = "mirror"\n\n[source.mirror]\nregistry = "%s"\n' "$CARGO_MIRROR" > "$CARGO_HOME/config.toml"; \
    fi
# 版本写死、--locked 用它发布时自带的 Cargo.lock:同一份 Dockerfile 在哪台机器、哪天构建,出来的都是同一个 sqlx-cli
# (写成 ^0.9 的话,这一层缓存一失效就可能换成更新的小版本)。和 Cargo.lock 里 sqlx 的版本保持一致,升 sqlx 时一起改。
RUN --mount=type=cache,id=baserust-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=baserust-sqlx-target,target=/sqlx-target,sharing=locked \
    CARGO_TARGET_DIR=/sqlx-target cargo install sqlx-cli --version =0.9.1 --locked --no-default-features --features rustls,postgres

# ---- migrate:精简迁移镜像 = slim + sqlx 二进制 + migrations(跑完即退出)----
# 运行期只需 sqlx 二进制,不需 Rust 工具链 → 从 ~1.6G(整套 rust 镜像 + 编译缓存)降到 ~90MB。
# ca-certificates:prod 连托管 PG 走 TLS 时要(本地 sslmode=disable 用不上,但留着不亏)。
# 放在 runtime 之前,使 runtime 仍是 Dockerfile 的默认(最后)stage。
FROM debian:bookworm-slim AS migrate
# 可选:Debian 镜像(如 http://mirrors.aliyun.com;不传 = 官方源)。
ARG APT_MIRROR=
RUN if [ -n "$APT_MIRROR" ]; then sed -i "s|http://deb.debian.org|$APT_MIRROR|g" /etc/apt/sources.list.d/debian.sources; fi
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=sqlx /usr/local/cargo/bin/sqlx /usr/local/bin/sqlx
COPY migrations ./migrations
COPY scripts/migrate-all.sh ./migrate-all.sh
# 入口脚本按 schema 遍历:每个 schema 用对应 role 迁移(空 schema 跳过)。role 名/密码由环境注入。
# 不带参数 = run;容器参数可给 `info`(查看)/ `revert <schema>`(回滚),用法见脚本头部。本地另有 `just migrate-app-info` 等。
ENTRYPOINT ["sh", "./migrate-all.sh"]

# ---- runtime:精简镜像,只放二进制 ----
FROM debian:bookworm-slim AS runtime
# 可选:Debian 镜像(如 http://mirrors.aliyun.com;不传 = 官方源)。
ARG APT_MIRROR=
RUN if [ -n "$APT_MIRROR" ]; then sed -i "s|http://deb.debian.org|$APT_MIRROR|g" /etc/apt/sources.list.d/debian.sources; fi
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -r -u 10001 app
# 两个进程二进制:baserust(app,默认 ENTRYPOINT)+ idm(分进程,compose 里 override entrypoint)。
COPY --from=builder /out/baserust /usr/local/bin/baserust
COPY --from=builder /out/idm /usr/local/bin/idm
# 运维工具:search 读模型全量回填(多租户升级后成员索引是空的,要跑一次;投影漂移时也用它)。
# 用法:同一镜像覆盖 entrypoint,要 idm / app / search 三个库的地址和账号 —— 生产由 docker-compose.prod.yml 的
# rebuild-search 服务给(常驻的 app 进程不连 idm / search,它的容器里没有这两份账号)。
COPY --from=builder /out/rebuild_search /usr/local/bin/rebuild_search
USER app

# 容器内不写文件日志:不设 LOG_FILE → 只输出 stdout,由 docker/k8s 收集。
#
# MALLOC_MMAP_THRESHOLD_:大于它的内存块用完直接还给系统。argon2 每算一次密码要一块约 19 MiB 的内存,glibc 缺省会在释放过
# 大块之后把这个阈值自动抬高,之后每条线程各留一块不还 —— 实测 64 个并发登录就超过 idm 的 1 GB 上限被杀。设了就固定在
# 初始值 128 KiB、不再自动抬高(mallopt(3) 的 M_MMAP_THRESHOLD);代价是每次重新向系统要内存,登录吞吐低约两成。
ENV BIND_ADDR=0.0.0.0:8080 \
    RUST_LOG=info,baserust=info \
    MALLOC_MMAP_THRESHOLD_=131072
EXPOSE 8080
ENTRYPOINT ["baserust"]
