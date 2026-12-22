FROM node:24-alpine
RUN apk add --no-cache openssl && mkdir -p /data && chown node:node /data && chmod 700 /data
WORKDIR /app
COPY index.html analysis-worker.js app.js engine.js sets.js public-catalog.js device.js fortigate.js library.js governance.js profiles.js review.js views.js audit.js audit.css portal.js workspace.js workflows.js workspace.css operations.cjs portal.css server.cjs README.md DEPLOY.md sample.csv baseline.csv docker-start.cjs ./
ENV NODE_ENV=production POLICYLENS_DATA=/data HOST_IP=0.0.0.0 PORT=8834 TLS_CERT=/data/server.crt TLS_KEY=/data/server.key
USER node
EXPOSE 8834
VOLUME ["/data"]
HEALTHCHECK --interval=20s --start-period=10s --timeout=5s --retries=3 CMD ["node","docker-start.cjs","health"]
CMD ["node","docker-start.cjs"]
