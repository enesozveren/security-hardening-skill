FROM node:20

WORKDIR /app

ENV NODE_ENV=production
ENV DATABASE_URL=postgres://fieldsync:Fs-Pr0d-Db-9xK2mQ@fieldsync-db.internal.example:5432/fieldsync
ENV AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
ENV AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY

COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY . .

EXPOSE 8080
CMD ["node", "src/server.js"]
