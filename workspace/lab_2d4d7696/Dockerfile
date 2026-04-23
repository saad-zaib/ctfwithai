FROM node:18-alpine

WORKDIR /app

COPY package.json /app/package.json
RUN npm install --omit=dev

COPY app.js /app/app.js
COPY views /app/views

EXPOSE 3000

CMD ["npm", "start"]
