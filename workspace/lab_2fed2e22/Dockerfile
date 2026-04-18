FROM node:20-alpine
WORKDIR /app
RUN npm config set legacy-peer-deps true
COPY package.json ./
RUN npm install --legacy-peer-deps
COPY . .
EXPOSE 3000
CMD ["npm", "run", "dev"]