FROM node:20-bookworm
WORKDIR /app
COPY package.json /app/package.json
RUN npm install --omit=dev
COPY app.js /app/app.js
EXPOSE 3002
CMD ["npm", "start"]