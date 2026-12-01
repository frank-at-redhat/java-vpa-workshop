# The same image, passing the gate: the image carries the application and
# the Deployment carries its sizing. MAVEN_OPTS in the build stage is
# fine; only the final stage becomes the image.
FROM registry.access.redhat.com/ubi9/openjdk-21:1.23 AS build
ENV MAVEN_OPTS="-Xmx1g"
COPY . /src
RUN mvn -q -f /src/pom.xml package

FROM registry.access.redhat.com/ubi9/openjdk-21-runtime:1.23
COPY --from=build /src/target/app.jar /deployments/app.jar
ENTRYPOINT ["java", "-jar", "/deployments/app.jar"]
