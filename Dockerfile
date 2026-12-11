# .NET version the server runs on: 10.0 (default) or 11.0
#   docker build --build-arg DOTNET_VERSION=11.0 .
ARG DOTNET_VERSION=10.0

# Build stage. Always the newest SDK: it builds both targets, an older one cannot build net11.0.
FROM mcr.microsoft.com/dotnet/sdk:11.0 AS build
ARG DOTNET_VERSION
WORKDIR /src

COPY CnCNetServer.csproj .
RUN dotnet restore CnCNetServer.csproj

COPY . .
RUN dotnet publish CnCNetServer.csproj -c Release -f net${DOTNET_VERSION} -r linux-x64 --self-contained true -o /app/publish

# Runtime stage
# Both stages use floating tags on purpose: the .NET runtime is compiled into the
# single-file binary by the SDK stage, so a rebuild is what brings in runtime and OS fixes.
# An image that is never rebuilt keeps the runtime of its build day.
FROM mcr.microsoft.com/dotnet/runtime-deps:${DOTNET_VERSION} AS runtime
WORKDIR /app

RUN apt-get update && apt-get -y upgrade && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*

COPY --from=build /app/publish .

# Geo country database (DB-IP Country Lite, CC-BY)
# Optional country database (DB-IP Country Lite). The bracket makes the pattern a
# glob, so the build still succeeds when the file is not present in the context.
COPY dbip-country-lite.mmd[b] /app/

# The log directory belongs to the unprivileged user that the .NET base images provide
# (APP_UID, 1654). The image still starts as root for the sake of existing installations whose
# mounted ./logs and appsettings.json belong to root; the compose files run it as that user.
RUN mkdir -p /app/logs && chown "$APP_UID:$APP_UID" /app/logs

# Nothing attaches a debugger or profiler to this container; without this the runtime creates
# its diagnostics pipes in /tmp.
ENV DOTNET_EnableDiagnostics=0

EXPOSE 50001/udp
EXPOSE 50000/udp
EXPOSE 50000/tcp
EXPOSE 8054/udp
EXPOSE 3478/udp
EXPOSE 1337/tcp

ENTRYPOINT ["./cncnet-server"]
