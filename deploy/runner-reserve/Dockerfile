# Keep the distribution ABI/package identity while backporting one upstream fix.
FROM docker.io/library/ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS patched-libbpf
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential ca-certificates curl debhelper fakeroot libelf-dev patch \
        pkg-config python3 zlib1g-dev \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 libbpf-builder \
    && useradd --uid 10001 --gid 10001 --create-home --shell /bin/sh libbpf-builder \
    && install -d -o 10001 -g 10001 -m 0755 /opt/victron-libbpf-build /opt/victron-libbpf
WORKDIR /opt/victron-libbpf-inputs
COPY scripts/build_runner_libbpf.py scripts/build_runner_libbpf.py
COPY .github/containers/runner-libbpf.json .github/containers/runner-libbpf.json
COPY .github/containers/libbpf/0001-restrict-core-poisoning.patch .github/containers/libbpf/0001-restrict-core-poisoning.patch
USER 10001:10001
RUN umask 022 && TARGETARCH="$TARGETARCH" python3 scripts/build_runner_libbpf.py
# Compile only the affected codecparsers library, preserving all browser plugins.
FROM docker.io/library/ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS patched-gstreamer
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends \
        binutils build-essential ca-certificates curl dpkg-dev \
        libgstreamer-plugins-base1.0-dev libgstreamer1.0-dev meson ninja-build \
        patch pkg-config python3 xz-utils \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 gstreamer-builder \
    && useradd --uid 10001 --gid 10001 --create-home --shell /bin/sh gstreamer-builder \
    && install -d -o 10001 -g 10001 -m 0755 /opt/victron-gstreamer-build /opt/victron-gstreamer
WORKDIR /opt/victron-gstreamer-inputs
COPY scripts/build_runner_gstreamer.py scripts/build_runner_gstreamer.py
COPY .github/containers/runner-gstreamer.json .github/containers/runner-gstreamer.json
COPY .github/containers/gstreamer/0001-h265-parser-bounds.patch .github/containers/gstreamer/0001-h265-parser-bounds.patch
USER 10001:10001
RUN umask 022 && TARGETARCH="$TARGETARCH" python3 scripts/build_runner_gstreamer.py
# Exercise this base's dpkg path filters before the full image build. Compilation
# stays unprivileged; this disposable stage only unpacks and checks the payload.
USER 0:0
RUN dpkg --path-include='/usr/share/locale/*/LC_MESSAGES/gst-plugins-bad-1.0.mo' \
        --unpack /opt/victron-gstreamer/libgstreamer-plugins-bad1.0-0.deb /opt/victron-gstreamer/gstreamer1.0-plugins-bad.deb \
    && sha256sum --check /opt/victron-gstreamer/installed.sha256
# Replace the two ASP.NET Core assemblies bundled by the runner with the reviewed
# 8.0.34 servicing build; the final stage verifies the payload and deps.json.
FROM docker.io/library/ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS patched-webutilities
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -o 10001 -g 10001 -m 0755 /opt/victron-webutilities
WORKDIR /opt/victron-webutilities-inputs
COPY scripts/patch_runner_webutilities.py scripts/patch_runner_webutilities.py
COPY .github/containers/runner-webutilities.json .github/containers/runner-webutilities.json
USER 10001:10001
RUN umask 022 && python3 scripts/patch_runner_webutilities.py
FROM --platform=$BUILDPLATFORM docker.io/library/golang@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS patched-go-tools
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 go-builder \
    && useradd --uid 10001 --gid 10001 --create-home --shell /bin/sh go-builder \
    && install -d -o 10001 -g 10001 -m 0755 \
        /home/go-builder/go/pkg/mod /home/go-builder/.cache/go-build \
        /opt/victron-go-tools-build /opt/victron-go-tools \
    && chown 10001:10001 /home/go-builder/go /home/go-builder/go/pkg \
        /home/go-builder/.cache
ENV HOME=/home/go-builder \
    GOPATH=/home/go-builder/go \
    GOMODCACHE=/home/go-builder/go/pkg/mod \
    GOCACHE=/home/go-builder/.cache/go-build
WORKDIR /opt/victron-go-tools-inputs
COPY scripts/build_runner_go_tools.py scripts/build_runner_go_tools.py
COPY .github/containers/runner-go-tools.json .github/containers/runner-go-tools.json
COPY .github/containers/runner-go-tools/ .github/containers/runner-go-tools/
USER 10001:10001
# Check the actual image-stage identity and permissions before any source build.
# Upstream root-only tests select their own skip paths; unit packages stay intact.
RUN test "$(id -u)" = 10001 && test "$(id -u -r)" = 10001 \
    && test "$(id -g)" = 10001 && test "$(id -g -r)" = 10001 \
    && for path in "$HOME" "$GOPATH" "$GOMODCACHE" "$GOCACHE" \
        /opt/victron-go-tools-build /opt/victron-go-tools; do \
        test -d "$path" && test ! -L "$path" && test -w "$path" && test -x "$path" \
        && test "$(stat -c '%u:%g' "$path")" = 10001:10001 || exit 1; \
    done \
    && test -w /tmp && test -x /tmp \
    && find /opt/victron-go-tools-inputs -exec sh -ec '\
        for path do \
            test ! -L "$path" && test -r "$path" && test ! -w "$path" \
                && test "$(stat -c "%u:%g" "$path")" = 0:0 || exit 1; \
            if test -d "$path"; then test -x "$path"; else test -f "$path"; fi || exit 1; \
        done' sh {} + \
    && printf 'Go source builder uid=%s gid=%s; workspace/cache ownership and readonly inputs verified\n' \
        "$(id -u)" "$(id -g)"
RUN umask 022 && python3 scripts/build_runner_go_tools.py containerd \
    && python3 scripts/build_runner_go_tools.py buildx \
    && python3 scripts/build_runner_go_tools.py compose \
    && go clean -modcache -cache
FROM docker.io/library/docker@sha256:13e787938caa6db4659ffe840640dddf1c406e2cff139d315df75c3407345ca5 AS docker
FROM docker.io/library/node@sha256:55fb5f5a527ea2c5c4a95f963e48ef90aa38c7b346054fdc8ee9957a2b55d205 AS node
# Runner v2.339.0 carries its own bundled Node and .NET payload.
FROM ghcr.io/actions/actions-runner@sha256:10b27a808cadac719f97ba54e0aad3f97de2809fae33a9d7c0e7173147952359 AS runner
# Stage only the existing allowlisted local inputs on an empty filesystem.
# Keeping these COPY operations off the populated runner avoids native snapshots
# of the browser installation for each small input file.
FROM scratch AS runner-inputs
COPY .github/containers/runner-browsers.json /opt/victron-image-build/browsers/.github/containers/runner-browsers.json
COPY scripts/install_runner_browsers.py scripts/browser-toolchains.json /opt/victron-image-build/browsers/scripts/
COPY .github/containers/runner-browsers/ /opt/victron-image-build/browsers/.github/containers/runner-browsers/
COPY .github/gh/release.json /tmp/reserve-gh/.github/gh/release.json
COPY scripts/install_release_gh.py /tmp/reserve-gh/scripts/install_release_gh.py
COPY scripts/async_process.py /tmp/reserve-gh/scripts/async_process.py
COPY .github/containers/runner-npm.json /opt/victron-image-build/npm/.github/containers/runner-npm.json
COPY scripts/install_runner_npm.py /opt/victron-image-build/npm/scripts/install_runner_npm.py
COPY deploy/runner-reserve/qualify-npm.cjs /opt/victron-image-build/npm/qualify-npm.cjs
COPY scripts/prune_runner_npm.py /tmp/prune_runner_npm.py
COPY .github/containers/runner-webutilities.json /opt/victron-image-build/webutilities/.github/containers/runner-webutilities.json
COPY scripts/patch_runner_webutilities_deps.py /opt/victron-image-build/webutilities/scripts/patch_runner_webutilities_deps.py
COPY deploy/runner-reserve/start-runner.sh deploy/runner-reserve/sandbox-docker.sh \
    deploy/runner-reserve/qualify.sh deploy/runner-reserve/qualify-npm.cjs \
    deploy/runner-reserve/qualify-browsers.cjs \
    deploy/runner-reserve/guard-ca.crt /opt/victron-ci-reserve/
FROM docker.io/library/ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
SHELL ["/bin/bash", "-eo", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get -o Dpkg::Options::=--force-unsafe-io install -y --no-install-recommends \
    apt \
    bash \
    build-essential \
    ca-certificates \
    cmake \
    curl \
    git \
    gpgv \
    iproute2 \
    iptables \
    jq \
    libapt-pkg6.0t64 \
    libdbus-1-dev \
    libffi-dev \
    libglib2.0-dev \
    libicu74 \
    libkrb5-3 \
    liblttng-ust1t64 \
    libssl-dev \
    libzstd1 \
    openjdk-21-jre-headless \
    pkg-config \
    postgresql-client \
    procps \
    python3 \
    python3-dev \
    python3-pip \
    python3-venv \
    sudo \
    tar \
    unzip \
    util-linux \
    wget \
    xz-utils \
    zip \
    zlib1g \
    zstd \
    && \
    useradd --uid 1001 --create-home --shell /bin/bash runner && \
    printf 'runner ALL=(ALL) NOPASSWD:ALL\n' > /etc/sudoers.d/runner && \
    chmod 0440 /etc/sudoers.d/runner && \
    mkdir -p /opt/hostedtoolcache && \
    chown runner:runner /opt/hostedtoolcache
# Assemble the populated root filesystem in one step. All sources are read-only
# pinned stages; no writable cache or host directory is mounted. Preserve the
# existing install/verification order and replace files without following links.
# Directory content copies retain the destination root mode/owner, copy nested
# metadata, and set its timestamp from the source, matching the COPY contract.
RUN --mount=type=bind,from=runner-inputs,target=/tmp/runner-inputs,ro \
    --mount=type=bind,from=patched-libbpf,source=/opt/victron-libbpf,target=/tmp/runner-libbpf,ro \
    --mount=type=bind,from=patched-gstreamer,source=/opt/victron-gstreamer,target=/tmp/runner-gstreamer,ro \
    --mount=type=bind,from=patched-webutilities,source=/opt/victron-webutilities,target=/tmp/runner-webutilities,ro \
    --mount=type=bind,from=docker,source=/usr/local,target=/tmp/runner-docker,ro \
    --mount=type=bind,from=patched-go-tools,source=/opt/victron-go-tools,target=/tmp/runner-go-tools,ro \
    --mount=type=bind,from=accepted-tools,source=/,target=/tmp/runner-accepted-tools,ro \
    --mount=type=bind,from=node,source=/usr/local/bin/node,target=/tmp/runner-node,ro \
    --mount=type=bind,from=runner,source=/home/runner,target=/tmp/runner-home,ro \
    copy_contents() ( \
        local source="$1" destination="$2"; \
        test -d "$source" && test ! -L "$source" \
            && test -d "$destination" && test ! -L "$destination" || return 1; \
        shopt -s dotglob nullglob; \
        local entries=("$source"/*); \
        if [[ "${#entries[@]}" -gt 0 ]]; then \
            cp -a --remove-destination -- "${entries[@]}" "$destination/" || return; \
        fi; \
        touch -r "$source" "$destination"; \
    ) \
    && cp -a --remove-destination /tmp/runner-inputs/opt/victron-image-build /opt/ \
    && cp -a --remove-destination /tmp/runner-inputs/tmp/reserve-gh /tmp/ \
    && cp -a --remove-destination /tmp/runner-inputs/tmp/prune_runner_npm.py /tmp/ \
    && cp -a --remove-destination /tmp/runner-inputs/opt/victron-ci-reserve /opt/ \
    && python3 /opt/victron-image-build/browsers/scripts/install_runner_browsers.py \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /tmp/victron-libbpf/ \
    && cp -a --remove-destination /tmp/runner-libbpf/libbpf1.deb \
        /tmp/runner-libbpf/installed.sha256 /tmp/victron-libbpf/ \
    && mkdir -p /usr/local/share/victron-libbpf/ \
    && copy_contents /tmp/runner-libbpf/notices /usr/local/share/victron-libbpf/ \
    && dpkg -i /tmp/victron-libbpf/libbpf1.deb \
    && test "$(dpkg-query -W -f='${Version}' libbpf1)" = '1:1.3.0-2build2+victron1' \
    && sha256sum --check /tmp/victron-libbpf/installed.sha256 \
    && rm -rf /tmp/victron-libbpf \
    && mkdir -p /tmp/victron-gstreamer/ \
    && cp -a --remove-destination \
        /tmp/runner-gstreamer/libgstreamer-plugins-bad1.0-0.deb \
        /tmp/runner-gstreamer/gstreamer1.0-plugins-bad.deb \
        /tmp/runner-gstreamer/installed.sha256 /tmp/victron-gstreamer/ \
    && mkdir -p /usr/local/share/victron-gstreamer/ \
    && copy_contents /tmp/runner-gstreamer/notices /usr/local/share/victron-gstreamer/ \
    && dpkg --path-include='/usr/share/locale/*/LC_MESSAGES/gst-plugins-bad-1.0.mo' \
        -i /tmp/victron-gstreamer/libgstreamer-plugins-bad1.0-0.deb /tmp/victron-gstreamer/gstreamer1.0-plugins-bad.deb \
    && test "$(dpkg-query -W -f='${Version}' libgstreamer-plugins-bad1.0-0)" = '1.24.2-1ubuntu4+victron1' \
    && test "$(dpkg-query -W -f='${Version}' gstreamer1.0-plugins-bad)" = '1.24.2-1ubuntu4+victron1' \
    && sha256sum --check /tmp/victron-gstreamer/installed.sha256 \
    && rm -rf /tmp/victron-gstreamer \
    && tls_flags=(--proto '=https' --proto-redir '=https') \
    && arch="$(dpkg --print-architecture)" \
    && case "$arch" in amd64|arm64) ;; *) exit 1 ;; esac \
    && curl --fail --silent --show-error --location "${tls_flags[@]}" \
        --connect-timeout 15 --max-time 180 --max-filesize 33554432 \
        "https://github.com/cli/cli/releases/download/v2.108.0/gh_2.108.0_linux_${arch}.tar.gz" \
        --output /tmp/reserve-gh/archive.tar.gz \
    && GODEBUG=fips140=on python3 /tmp/reserve-gh/scripts/install_release_gh.py \
        --archive /tmp/reserve-gh/archive.tar.gz --output /usr/local/bin/gh --system-image-install \
    && test "$(command -v gh)" = /usr/local/bin/gh \
    && gh api --paginate --slurp --help >/dev/null \
    && gh api --help | grep -F -- '--slurp' >/dev/null \
    && rm -rf /tmp/reserve-gh \
    && mkdir -p /usr/local/bin/ \
    && copy_contents /tmp/runner-docker/bin /usr/local/bin/ \
    && mkdir -p /usr/local/libexec/docker/cli-plugins/ \
    && copy_contents /tmp/runner-docker/libexec/docker/cli-plugins /usr/local/libexec/docker/cli-plugins/ \
    && mkdir -p /usr/local/bin/ \
    && copy_contents /tmp/runner-go-tools/bin /usr/local/bin/ \
    && mkdir -p /usr/local/libexec/docker/cli-plugins/ \
    && copy_contents /tmp/runner-go-tools/cli-plugins /usr/local/libexec/docker/cli-plugins/ \
    && mkdir -p /usr/local/share/licenses/victron-go-tools/ \
    && copy_contents /tmp/runner-go-tools/notices /usr/local/share/licenses/victron-go-tools/ \
    && mkdir -p /usr/local/bin \
    && cp -a --remove-destination /tmp/runner-accepted-tools/usr/bin/buildkit-runc /usr/local/bin/runc \
    && mkdir -p /usr/local/share/licenses/accepted-oci-tools/ \
    && copy_contents /tmp/runner-accepted-tools/usr/share/licenses/oci-tools /usr/local/share/licenses/accepted-oci-tools/ \
    && mkdir -p /usr/local/bin \
    && cp -a --remove-destination /tmp/runner-node /usr/local/bin/node \
    && mkdir -p /usr/local/lib/node_modules \
    && curl --fail --silent --show-error --location "${tls_flags[@]}" \
        --connect-timeout 15 --max-time 180 --max-filesize 20971520 \
        https://registry.npmjs.org/npm/-/npm-11.21.1.tgz --output /opt/victron-image-build/npm/npm.tgz \
    && curl --fail --silent --show-error --location "${tls_flags[@]}" \
        --connect-timeout 15 --max-time 180 --max-filesize 20971520 \
        https://registry.npmjs.org/undici/-/undici-6.29.1.tgz --output /opt/victron-image-build/npm/undici.tgz \
    && curl --fail --silent --show-error --location "${tls_flags[@]}" \
        --connect-timeout 15 --max-time 180 --max-filesize 20971520 \
        https://registry.npmjs.org/ip-address/-/ip-address-10.7.4.tgz --output /opt/victron-image-build/npm/ip-address.tgz \
    && curl --fail --silent --show-error --location "${tls_flags[@]}" \
        --connect-timeout 15 --max-time 180 --max-filesize 20971520 \
        https://registry.npmjs.org/tar/-/tar-7.5.24.tgz --output /opt/victron-image-build/npm/tar.tgz \
    && python3 /opt/victron-image-build/npm/scripts/install_runner_npm.py \
    && ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && node /opt/victron-image-build/npm/qualify-npm.cjs \
    && rm -rf /opt/victron-image-build/npm \
    && mkdir -p /home/runner/ \
    && copy_contents /tmp/runner-home /home/runner/ \
    && cp -a --remove-destination /tmp/runner-webutilities/Microsoft.AspNetCore.WebUtilities.dll \
        /tmp/runner-webutilities/Microsoft.Net.Http.Headers.dll /home/runner/bin/ \
    && python3 /opt/victron-image-build/webutilities/scripts/patch_runner_webutilities_deps.py \
        /opt/victron-image-build/webutilities/.github/containers/runner-webutilities.json /home/runner/bin \
    && (cd /home/runner/bin && sha256sum --check /tmp/runner-webutilities/installed.sha256) \
    && mkdir -p /usr/local/share/licenses/victron-webutilities/ \
    && copy_contents /tmp/runner-webutilities/notices /usr/local/share/licenses/victron-webutilities/ \
    && chown -hR 1001:1001 /home/runner/ \
    && python3 /tmp/prune_runner_npm.py /home/runner \
    && rm /tmp/prune_runner_npm.py \
    && /home/runner/externals/node24/bin/node \
        -e 'require("node:crypto"); require("node:fs"); console.log(process.version)' \
    && python3 /opt/victron-image-build/browsers/scripts/install_runner_browsers.py --qualify \
    && rm -rf /opt/victron-image-build/browsers \
    && chmod 0755 /opt/victron-ci-reserve/*.sh && \
    node --version && docker --version
ENV HOME=/home/runner RUNNER_TOOL_CACHE=/opt/hostedtoolcache AGENT_TOOLSDIRECTORY=/opt/hostedtoolcache ImageOS=ubuntu24
WORKDIR /home/runner
USER 1001:1001
RUN test "$(id -u)" = 1001 && test "$(id -u -r)" = 1001 \
    && test "$(id -g)" = 1001 && test "$(id -g -r)" = 1001 \
    && ./bin/Runner.Listener --version \
    && test -d _diag && test ! -L _diag && test -w _diag \
    && test "$(stat -c '%u:%g' _diag)" = 1001:1001
ENTRYPOINT ["/opt/victron-ci-reserve/start-runner.sh"]
