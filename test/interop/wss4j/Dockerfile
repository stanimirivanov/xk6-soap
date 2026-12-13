# Maven 3.9.16, Temurin JDK 26.0.2.1; release-21 bytecode. Digest pins the base.
FROM maven:3.10.0-eclipse-temurin-27@sha256:a83dca2f65c72ace081f55a63231adbd6d88741caa4fdc68f7d5c9e450d1070c AS build
WORKDIR /build
COPY pom.xml maven-build.sh central-fallback.xml central-fallback-eu.xml ./
COPY src src
RUN sh maven-build.sh
COPY generate-keys.sh client-cert.pem ./
RUN sh generate-keys.sh /build/test-keys && keytool -importcert -noprompt -alias fixture-client -file client-cert.pem -keystore test-keys/server.p12 -storepass fixture-only

FROM maven:3.10.0-eclipse-temurin-27@sha256:a83dca2f65c72ace081f55a63231adbd6d88741caa4fdc68f7d5c9e450d1070c
WORKDIR /fixture
COPY --from=build /build/target/classes ./classes
COPY --from=build /build/target/dependency ./lib
COPY --from=build /build/test-keys ./test-keys
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=50", "-cp", "classes:lib/*", "fixture.Fixture"]
