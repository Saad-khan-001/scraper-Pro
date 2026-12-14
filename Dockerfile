FROM node:24-alpine
WORKDIR /app
COPY package.json ./
COPY src ./src
COPY public ./public
RUN mkdir -p data && addgroup -S app && adduser -S app -G app && chown -R app:app /app
USER app
ENV PORT=8000
EXPOSE 8000
CMD ["node", "src/server.js"]
