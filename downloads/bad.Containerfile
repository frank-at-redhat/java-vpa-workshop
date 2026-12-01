# A Containerfile that fails the gate: JVM sizing baked into the image,
# and a shell-form ENTRYPOINT that keeps SIGTERM away from the JVM.
FROM registry.access.redhat.com/ubi9/openjdk-21:latest AS build
COPY . /src
RUN mvn -q -f /src/pom.xml package

FROM registry.access.redhat.com/ubi9/openjdk-21-runtime:latest
ENV JAVA_OPTS="-Xmx2g -XX:+UseG1GC" APP_HOME=/deployments
COPY --from=build /src/target/app.jar /deployments/app.jar
ENTRYPOINT java -Xms1g -jar /deployments/app.jar
