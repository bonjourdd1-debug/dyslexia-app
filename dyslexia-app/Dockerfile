FROM node:22-alpine
WORKDIR /app
COPY package.json server.js ./
COPY public ./public
ENV PORT=3000 DB_FILE=/data/cdi4.db
RUN mkdir -p /data
EXPOSE 3000
CMD ["node", "--no-warnings", "server.js"]
