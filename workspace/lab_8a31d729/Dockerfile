FROM node:18-alpine
WORKDIR /app
COPY package.json /app/package.json
RUN npm install
COPY app.js /app/app.js
COPY flag.txt /flag.txt
EXPOSE 3000
CMD ["npm", "start"]
