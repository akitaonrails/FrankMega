# check=error=true

# This Dockerfile is designed for production, not development. Use with Kamal or build'n'run by hand:
# docker build -t frank_mega .
# docker run -d -p 80:80 -e RAILS_MASTER_KEY=<value from config/master.key> --name frank_mega frank_mega

# For a containerized dev environment, see Dev Containers: https://guides.rubyonrails.org/getting_started_with_devcontainer.html

# Pinned 2026-12-07 from Docker Hub's ruby:3.4.13-slim manifest.
FROM docker.io/library/ruby:3.4.13-slim@sha256:d1495ff8630c2f86d61f9bda1b8951851f90274aa840c7e62e97876f7c4b3130 AS base

# Rails app lives here
WORKDIR /rails

# Install base packages
RUN apt-get update -qq && \
    apt-get install --no-install-recommends -y curl libjemalloc2 libvips sqlite3 && \
    ln -s /usr/lib/$(uname -m)-linux-gnu/libjemalloc.so.2 /usr/local/lib/libjemalloc.so && \
    rm -rf /var/lib/apt/lists /var/cache/apt/archives

# Set production environment variables and enable jemalloc for reduced memory usage and latency.
# MAX_REQUEST_BODY is enforced by Thruster before Rails receives the request (0 is unlimited).
# THRUSTER_LOG_REQUESTS disables proxy request logs that could contain capability URLs.
ENV RAILS_ENV="production" \
    BUNDLE_DEPLOYMENT="1" \
    BUNDLE_PATH="/usr/local/bundle" \
    BUNDLE_WITHOUT="development" \
    MAX_REQUEST_BODY="1181116006" \
    THRUSTER_LOG_REQUESTS="0" \
    LD_PRELOAD="/usr/local/lib/libjemalloc.so"

# Throw-away build stage to reduce size of final image
FROM base AS build

# Install packages needed to build gems
RUN apt-get update -qq && \
    apt-get install --no-install-recommends -y build-essential git libssl-dev libyaml-dev pkg-config && \
    rm -rf /var/lib/apt/lists /var/cache/apt/archives

# Install application gems
COPY vendor/* ./vendor/
COPY Gemfile Gemfile.lock ./

RUN bundle install && \
    rm -rf ~/.bundle/ "${BUNDLE_PATH}"/ruby/*/cache "${BUNDLE_PATH}"/ruby/*/bundler/gems/*/.git && \
    # -j 1 disable parallel compilation to avoid a QEMU bug: https://github.com/rails/bootsnap/issues/495
    bundle exec bootsnap precompile -j 1 --gemfile

# Copy application code
COPY . .

# Precompile bootsnap code for faster boot times.
# -j 1 disable parallel compilation to avoid a QEMU bug: https://github.com/rails/bootsnap/issues/495
RUN bundle exec bootsnap precompile -j 1 app/ lib/

# Precompiling assets for production without requiring secret RAILS_MASTER_KEY.
# Dummy values satisfy ENV.fetch calls in production config during asset compilation.
RUN SECRET_KEY_BASE_DUMMY=1 \
    HOST=build.invalid \
    WEBAUTHN_ORIGIN=https://build.invalid \
    WEBAUTHN_RP_ID=build.invalid \
    ACTIVE_RECORD_ENCRYPTION_PRIMARY_KEY=build-dummy-primary-key-placeholder \
    ACTIVE_RECORD_ENCRYPTION_DETERMINISTIC_KEY=build-dummy-deterministic-key-ph \
    ACTIVE_RECORD_ENCRYPTION_KEY_DERIVATION_SALT=build-dummy-derivation-salt-ph \
    ./bin/rails assets:precompile




# Final stage for app image
FROM base

# Run and own only the runtime files as a non-root user for security
RUN groupadd --system --gid 1000 rails && \
    useradd rails --uid 1000 --gid 1000 --create-home --shell /bin/bash
USER 1000:1000

# Copy built artifacts: gems, application
COPY --chown=rails:rails --from=build "${BUNDLE_PATH}" "${BUNDLE_PATH}"
COPY --chown=rails:rails --from=build /rails /rails

# Create storage directories
RUN mkdir -p /rails/storage/uploads /rails/db

# Entrypoint prepares the database.
ENTRYPOINT ["/rails/bin/docker-entrypoint"]

# Start server via Thruster by default, this can be overwritten at runtime
EXPOSE 80
CMD ["./bin/thrust", "./bin/rails", "server"]
