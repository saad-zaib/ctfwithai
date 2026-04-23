FROM node:18-alpine

WORKDIR /app

COPY package.json /app/package.json
RUN npm install --omit=dev

COPY server.js /app/server.js
COPY views /app/views

EXPOSE 3000

CMD ["npm", "start"]
