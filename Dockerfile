#
# JWKS Server — build & run with Liberica hardened JRE
# ======================================================
# Build:   docker build -t jwks .
# Run:     docker run -p 41518:41518 -v ./data/jwks:/var/lib/jwks jwks
#

# ── Stage 1: Build ────────────────────────────────────────────────────────────
# BellSoft Liberica JDK 27 (amd64 + arm64). Official Maven images have no arm64,
# so Maven is fetched separately (same version as the Maven wrapper).
FROM bellsoft/liberica-openjdk-debian:27 AS builder

ARG MAVEN_VERSION=3.10.2

WORKDIR /build

RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates \
 && curl -fsSL "https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/${MAVEN_VERSION}/apache-maven-${MAVEN_VERSION}-bin.tar.gz" \
    | tar -xz -C /opt \
 && ln -s "/opt/apache-maven-${MAVEN_VERSION}/bin/mvn" /usr/local/bin/mvn \
 && rm -rf /var/lib/apt/lists/*

# Copy project files
COPY pom.xml .
COPY src src

# Build the application JAR (AOT is disabled by default)
RUN mvn -B package -DskipTests

# ── Stage 2: Runtime ──────────────────────────────────────────────────────────
# Liberica hardened JRE 27 — CDS enabled, non-root user, glibc
# Minimal attack surface, production-hardened JVM runtime
FROM bellsoft/hardened-liberica-runtime-container:jre-27-cds-nonroot-glibc

WORKDIR /app

# Copy the fat JAR from the builder stage
COPY --from=builder /build/target/jwks-0.1.jar app.jar

# Key storage directory — ownership matches appuser (UID 10001)
USER root
RUN mkdir -p /var/lib/jwks && chown -R 10001:10001 /var/lib/jwks
USER appuser

# Application port
EXPOSE 41518

# Container-aware heap sizing — let the JVM adapt to container memory limits
# CDS is already enabled in the base image for faster startup
# Prod defaults baked in; override at run time with -e / --env-file
ENV JAVA_OPTS="-XX:MaxRAMPercentage=75.0" \
    MICRONAUT_ENVIRONMENTS="prod" \
    TOKEN_EXPIRY_MINUTES="15" \
    JWK_ROTATION_INTERVAL_MINUTES="960"

# Self-contained healthcheck (busybox wget ships in the Liberica image)
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD busybox wget -qO- http://localhost:41518/health || exit 1

ENTRYPOINT ["sh", "-c", "java $JAVA_OPTS -jar app.jar"]
