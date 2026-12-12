# AI-CICD-01 P2: multi-stage build on digest-pinned .NET 10 images. The final image has no SDK and runs as non-root.
# Build context: repository root (docker-compose) or a verified archive of src/Sp.Services/Sp.CarBooking/ (CI).
# sdk:10.0 (SDK 10.0.405, runtime 10.0.16) and aspnet:10.0 (10.0.16), linux/amd64 manifests resolved 2026-12-12.
ARG SDK_IMAGE=mcr.microsoft.com/dotnet/sdk:10.0@sha256:87de5cc6cb291ce3cea5db0565351abee0eb95fdb3ab0c436467ddef9ba652e3
ARG RUNTIME_IMAGE=mcr.microsoft.com/dotnet/aspnet:10.0@sha256:f0dc895284a838b8b097657afb60a5daa7432b988f9e9aa173d01b4a672e18b5

FROM ${SDK_IMAGE} AS build
WORKDIR /src
COPY ["src/Sp.Services/Sp.CarBooking/Sp.CarBooking.Api/Sp.CarBooking.Api.csproj", "src/Sp.Services/Sp.CarBooking/Sp.CarBooking.Api/packages.lock.json", "src/Sp.Services/Sp.CarBooking/Sp.CarBooking.Api/"]
RUN dotnet restore "src/Sp.Services/Sp.CarBooking/Sp.CarBooking.Api/Sp.CarBooking.Api.csproj" --locked-mode
COPY ["src/Sp.Services/Sp.CarBooking/Sp.CarBooking.Api/", "src/Sp.Services/Sp.CarBooking/Sp.CarBooking.Api/"]
WORKDIR "/src/src/Sp.Services/Sp.CarBooking/Sp.CarBooking.Api"
RUN dotnet publish "Sp.CarBooking.Api.csproj" -c Release -o /app/publish --no-restore \
      -p:ContinuousIntegrationBuild=true -p:UseAppHost=false

# Publish output only, for the I1 determinism check (AC-01)
FROM scratch AS publish-out
COPY --from=build /app/publish /

# Restore closure only, for the candidate dependency check (T5)
FROM scratch AS assets-out
COPY --from=build /src/src/Sp.Services/Sp.CarBooking/Sp.CarBooking.Api/obj/project.assets.json /

FROM ${RUNTIME_IMAGE} AS final
# OS security patch on top of the pinned runtime (Trivy HIGH CVE-2026-136270, glibc). Exact versions, signed Ubuntu archive.
# Remove this layer once a rebuilt runtime image digest carries the fixed packages.
ARG GLIBC_FIXED=2.39-0ubuntu8.13
RUN apt-get update \
 && apt-get install -y --no-install-recommends --only-upgrade "libc6=${GLIBC_FIXED}" "libc-bin=${GLIBC_FIXED}" \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /var/log/apt /var/log/dpkg.log \
 && mkdir -p /app
WORKDIR /app
COPY --from=build /app/publish .
USER $APP_UID
EXPOSE 8080
ENTRYPOINT ["dotnet", "Sp.CarBooking.Api.dll"]
