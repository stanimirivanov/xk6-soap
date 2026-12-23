# Maven 3.9.16, Temurin JDK 26.0.2.1; release-21 bytecode. Digest pins the base.
FROM maven:3.10.2-eclipse-temurin-27@sha256:f290c21ed5f807f94c4d9cb4bfd7d73fa2be3b3905ee508130352935eea0e23f AS build
WORKDIR /build
COPY pom.xml maven-build.sh central-fallback.xml central-fallback-eu.xml ./
COPY src src
RUN sh maven-build.sh
COPY generate-keys.sh client-cert.pem ./
RUN sh generate-keys.sh /build/test-keys && keytool -importcert -noprompt -alias fixture-client -file client-cert.pem -keystore test-keys/server.p12 -storepass fixture-only

FROM maven:3.10.2-eclipse-temurin-27@sha256:f290c21ed5f807f94c4d9cb4bfd7d73fa2be3b3905ee508130352935eea0e23f
WORKDIR /fixture
COPY --from=build /build/target/classes ./classes
COPY --from=build /build/target/dependency ./lib
COPY --from=build /build/test-keys ./test-keys
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=50", "-cp", "classes:lib/*", "fixture.Fixture"]
