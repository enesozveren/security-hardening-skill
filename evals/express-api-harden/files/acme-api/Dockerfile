FROM node:16
WORKDIR /app
COPY . .
RUN npm install
ENV NODE_ENV=development
EXPOSE 3000
CMD ["node", "src/server.js"]
