# Stage 1: Build React 19 + Ant Design v6 frontend
FROM node:22-alpine AS frontend-builder
WORKDIR /app/frontend
COPY frontend/package*.json ./
RUN if [ -f package-lock.json ]; then npm ci; else npm install; fi
COPY frontend/ ./
RUN npm run build

# Stage 2: Build Spring Boot 3 + Java 17 backend with embedded frontend static assets
FROM maven:3.9-eclipse-temurin-17 AS backend-builder
WORKDIR /app/backend
COPY backend/pom.xml ./
RUN mvn -B dependency:go-offline dependency:resolve-plugins
COPY backend/src ./src
COPY --from=frontend-builder /app/frontend/dist ./src/main/resources/static
RUN mvn -B package -DskipTests

# Stage 3: Minimal JRE 17 runtime
FROM eclipse-temurin:17-jre-jammy
WORKDIR /app
RUN mkdir -p /app/data
COPY --from=backend-builder /app/backend/target/cloud-server-manager-backend-*.jar /app/app.jar

ENV CSM_DATA_DIR=/app/data \
    CSM_PORT=37701

EXPOSE 37701
VOLUME ["/app/data"]

ENTRYPOINT ["java", "-jar", "/app/app.jar"]
