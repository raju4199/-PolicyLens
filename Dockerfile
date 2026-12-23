FROM node:24-alpine
RUN apk add --no-cache openssl && mkdir -p /data && chown node:node /data && chmod 700 /data
RUN mkdir -p /run/policylens && chown node:node /run/policylens
WORKDIR /app
COPY chat-core.js chat-gateway.cjs chat-ui.js chat.css stream.cjs live.js policy-context.js fleet.js device-setup.js collector.cjs insights.js overview.js telemetry.js insights.css index.html analysis-worker.js app.js engine.js sets.js public-catalog.js device.js fortigate.js library.js governance.js profiles.js review.js views.js audit.js audit.css portal.js workspace.js workflows.js workspace.css operations.cjs portal.css server.cjs README.md DEPLOY.md USER_GUIDE.md OPERATIONS.md CHAT.md sample.csv baseline.csv docker-start.cjs ./
ENV NODE_ENV=production POLICYLENS_DATA=/data HOST_IP=0.0.0.0 PORT=8834 TLS_CERT=/data/server.crt TLS_KEY=/data/server.key
USER node
EXPOSE 8834
VOLUME ["/data"]
HEALTHCHECK --interval=20s --start-period=10s --timeout=5s --retries=3 CMD ["node","docker-start.cjs","health"]
CMD ["node","docker-start.cjs"]
